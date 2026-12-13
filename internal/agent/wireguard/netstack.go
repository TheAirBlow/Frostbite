package wireguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	wgtun "github.com/sagernet/wireguard-go/tun"
)

const nicID tcpip.NICID = 1

// netstack bridges a wireguard-go device to a userspace gVisor TCP/IP stack so every TCP stream and UDP flow from
// peers can be handed straight to embedded sing-box for sniffing, routing and accounting.
type netstack struct {
	tag    string
	mtu    int
	stack  *stack.Stack
	ep     *channel.Endpoint
	events chan wgtun.Event

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

type flowHandlers struct {
	onTCP func(conn net.Conn, src netip.AddrPort, dst netip.AddrPort)
	onUDP func(conn N.PacketConn, src netip.AddrPort, dst netip.AddrPort)
}

func newNetstack(tag, address string, mtu int, h flowHandlers) (*netstack, error) {
	prefix, err := netip.ParsePrefix(address)
	if err != nil {
		return nil, fmt.Errorf("bad tunnel address %q: %w", address, err)
	}
	if mtu <= 0 {
		mtu = 1420
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocolWithOptions(ipv4.Options{AllowExternalLoopbackTraffic: true}),
			ipv6.NewProtocolWithOptions(ipv6.Options{AllowExternalLoopbackTraffic: true}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	modBuf := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modBuf)

	ep := channel.New(1024, uint32(mtu), "")
	if tcperr := s.CreateNIC(nicID, ep); tcperr != nil {
		s.Close()
		return nil, fmt.Errorf("create gvisor nic: %s", tcperr)
	}

	protoNum := ipv4.ProtocolNumber
	if prefix.Addr().Is6() {
		protoNum = ipv6.ProtocolNumber
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol: protoNum,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(prefix.Addr().AsSlice()),
			PrefixLen: prefix.Bits(),
		},
	}
	if tcperr := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); tcperr != nil {
		s.Close()
		return nil, fmt.Errorf("add gvisor address: %s", tcperr)
	}

	// Accept packets for any destination IP and allow replying with that destination IP as source.
	if tcperr := s.SetPromiscuousMode(nicID, true); tcperr != nil {
		s.Close()
		return nil, fmt.Errorf("set promiscuous mode: %s", tcperr)
	}
	if tcperr := s.SetSpoofing(nicID, true); tcperr != nil {
		s.Close()
		return nil, fmt.Errorf("set spoofing: %s", tcperr)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	ns := &netstack{
		tag:    tag,
		mtu:    mtu,
		stack:  s,
		ep:     ep,
		events: make(chan wgtun.Event, 4),
		ctx:    ctx,
		cancel: cancel,
	}
	ns.events <- wgtun.EventUp

	tcpFwd := tcp.NewForwarder(s, 0, 2048, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		src, ok1 := addrPortFrom(id.RemoteAddress, id.RemotePort)
		dst, ok2 := addrPortFrom(id.LocalAddress, id.LocalPort)
		if !ok1 || !ok2 {
			r.Complete(true)
			return
		}
		var wq waiter.Queue
		ep, tcperr := r.CreateEndpoint(&wq)
		if tcperr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		ep.SocketOptions().SetKeepAlive(true)
		conn := gonet.NewTCPConn(&wq, ep)
		go h.onTCP(conn, src, dst)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		src, ok1 := addrPortFrom(id.RemoteAddress, id.RemotePort)
		dst, ok2 := addrPortFrom(id.LocalAddress, id.LocalPort)
		if !ok1 || !ok2 {
			return false
		}
		var wq waiter.Queue
		ep, tcperr := r.CreateEndpoint(&wq)
		if tcperr != nil {
			return false
		}
		conn := gonet.NewUDPConn(&wq, ep)
		pconn := &wgPacketConn{
			conn: conn,
			dst:  M.SocksaddrFrom(dst.Addr(), dst.Port()),
		}
		go h.onUDP(pconn, src, dst)
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return ns, nil
}

func addrPortFrom(addr tcpip.Address, port uint16) (netip.AddrPort, bool) {
	ip, ok := netip.AddrFromSlice(addr.AsSlice())
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), port), true
}

// --- wgtun.Device implementation ---

func (n *netstack) File() *os.File { return nil }

func (n *netstack) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := n.ep.ReadContext(n.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()

	view := pkt.ToView()
	defer view.Release()
	copied, err := view.Read(bufs[0][offset:])
	if err != nil && copied == 0 {
		return 0, err
	}
	sizes[0] = copied
	return 1, nil
}

func (n *netstack) Write(bufs [][]byte, offset int) (int, error) {
	written := 0
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		raw := b[offset:]
		var proto tcpip.NetworkProtocolNumber
		switch raw[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		})
		n.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
		written++
	}
	return written, nil
}

func (n *netstack) MTU() (int, error)          { return n.mtu, nil }
func (n *netstack) Name() (string, error)      { return n.tag, nil }
func (n *netstack) Events() <-chan wgtun.Event { return n.events }
func (n *netstack) BatchSize() int             { return 1 }

func (n *netstack) Close() error {
	n.once.Do(func() {
		n.cancel()
		n.ep.Close()
		close(n.events)
		n.stack.Close()
	})
	return nil
}

// wgPacketConn adapts a connected gVisor gonet.UDPConn into sing's N.PacketConn.
type wgPacketConn struct {
	conn *gonet.UDPConn
	dst  M.Socksaddr
}

func (c *wgPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	n, err := c.conn.Read(b.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	b.Truncate(n)
	return c.dst, nil
}

func (c *wgPacketConn) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	defer b.Release()
	_, err := c.conn.Write(b.Bytes())
	return err
}

func (c *wgPacketConn) Close() error                       { return c.conn.Close() }
func (c *wgPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wgPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wgPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wgPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
