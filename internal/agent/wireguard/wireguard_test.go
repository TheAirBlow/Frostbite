package wireguard

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"

	corewg "frostbite/internal/core/wireguard"
	"frostbite/internal/keys"
	"frostbite/internal/spec"
)

// wgClient is a real userspace WireGuard peer backed by gVisor, used to drive end-to-end tunnel tests.
type wgClient struct {
	ns  *netstack
	dev *device.Device
}

func startWGClient(t *testing.T, clientPriv, clientCIDR, serverPub, serverEndpoint string) *wgClient {
	t.Helper()
	ns, err := newNetstack("client", clientCIDR, 1420, flowHandlers{
		onTCP: func(c net.Conn, _, _ netip.AddrPort) { _ = c.Close() },
		onUDP: func(c N.PacketConn, _, _ netip.AddrPort) { _ = c.Close() },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	dev := device.NewDevice(ctx, ns, conn.NewDefaultBind(nil), device.NewLogger(device.LogLevelSilent, ""), 0)
	privHex, err := b64ToHex(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	pubHex, err := b64ToHex(serverPub)
	if err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\n", privHex, pubHex, serverEndpoint)
	if err := dev.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	c := &wgClient{ns: ns, dev: dev}
	t.Cleanup(func() {
		cancel()
		dev.Close()
		_ = ns.Close()
	})
	return c
}

func (c *wgClient) dialTCP(ctx context.Context, ip string, port uint16) (net.Conn, error) {
	addr := netip.MustParseAddr(ip)
	return gonet.DialContextTCP(ctx, c.ns.stack, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(addr.AsSlice()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (c *wgClient) dialUDP(ip string, port uint16) (*gonet.UDPConn, error) {
	addr := netip.MustParseAddr(ip)
	return gonet.DialUDP(c.ns.stack, nil, &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(addr.AsSlice()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func startTCPEcho(t *testing.T) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func startUDPEcho(t *testing.T) (string, uint16) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], raddr)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func TestWireGuardEndToEndStatsRoutingAndLivePeers(t *testing.T) {
	serverPair, err := keys.WireGuard()
	if err != nil {
		t.Fatal(err)
	}
	u1Pair, err := keys.WireGuard()
	if err != nil {
		t.Fatal(err)
	}
	u2Pair, err := keys.WireGuard()
	if err != nil {
		t.Fatal(err)
	}

	tcpHost, tcpPort := startTCPEcho(t)
	blockedHost, blockedPort := startTCPEcho(t)
	udpHost, udpPort := startUDPEcho(t)

	u1 := spec.User{ID: 1, Name: "alice", Password: u1Pair.Private}
	u2 := spec.User{ID: 2, Name: "bob", Password: u2Pair.Private}

	makeDaemon := func(port int, users ...spec.User) spec.Daemon {
		return spec.Daemon{
			Log: spec.Log{Level: "warning"},
			Inbounds: []spec.Inbound{
				{
					Tag:      "wg0",
					Protocol: spec.ProtoWireGuard,
					Listen:   "0.0.0.0",
					Port:     port,
					Options: spec.Options{
						WGSubnet:  "10.8.0.0/24",
						WGPrivate: serverPair.Private,
						WGPublic:  serverPair.Public,
						WGMTU:     1420,
					},
					Users: users,
				},
			},
			Outbounds: []spec.Outbound{
				{Tag: "direct", Kind: spec.OutDirect},
				{Tag: "block", Kind: spec.OutBlock},
			},
			Rules: []spec.Rule{
				{Port: []string{fmt.Sprintf("%d", blockedPort)}, Outbound: "block"},
			},
			Final: "direct",
		}
	}

	rt := New()
	t.Cleanup(func() { _ = rt.Close() })

	apply := func(d spec.Daemon) {
		t.Helper()
		raw, err := corewg.Render(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.Apply(context.Background(), d, raw); err != nil {
			t.Fatal(err)
		}
	}

	// Start with ephemeral port (0) and user u1.
	apply(makeDaemon(0, u1))
	srv := rt.servers["wg0"]
	if srv == nil {
		t.Fatal("wg0 server not started")
	}
	port := srv.listenPort()
	if port == 0 {
		t.Fatal("expected non-zero bound UDP port")
	}

	// Connect real WireGuard client as u1 (10.8.0.2/24).
	client := startWGClient(t, u1.Password, "10.8.0.2/24", serverPair.Public, fmt.Sprintf("127.0.0.1:%d", port))

	// 1. TCP echo through WireGuard -> gVisor -> embedded sing-box -> direct outbound.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tc, err := client.dialTCP(ctx, tcpHost, tcpPort)
	if err != nil {
		t.Fatalf("tcp dial through wireguard: %v", err)
	}
	payload := "hello over wireguard + sing-box!"
	if _, err := tc.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tc, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("tcp echo = %q, want %q", got, payload)
	}

	// Check online & stats while TCP connection is still open.
	st, err := rt.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Users["alice"].Up == 0 || st.Users["alice"].Down == 0 {
		t.Fatalf("expected non-zero stats for alice, got %+v", st.Users)
	}
	if len(st.Online["alice"]) == 0 || st.Online["alice"][0] != "10.8.0.2" {
		t.Fatalf("expected alice online at 10.8.0.2, got %+v", st.Online)
	}

	// 2. UDP echo through WireGuard -> gVisor -> embedded sing-box -> direct outbound.
	uc, err := client.dialUDP(udpHost, udpPort)
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	udpMsg := "udp-ping-wireguard"
	if _, err := uc.Write([]byte(udpMsg)); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 128)
	n, err := uc.Read(ubuf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(ubuf[:n]) != udpMsg {
		t.Fatalf("udp echo = %q, want %q", ubuf[:n], udpMsg)
	}
	_ = uc.Close()

	// 3. Routing rule in embedded sing-box rejects blockedPort.
	bc, err := client.dialTCP(ctx, blockedHost, blockedPort)
	if err == nil {
		_ = bc.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = bc.Write([]byte("hi"))
		buf := make([]byte, 16)
		if n, rerr := bc.Read(buf); rerr == nil && n > 0 {
			t.Fatalf("expected blocked port to fail, got %q", buf[:n])
		}
		_ = bc.Close()
	}

	// 4. Live peer update: add u2 without restarting the WireGuard device.
	apply(makeDaemon(0, u1, u2))
	if rt.servers["wg0"] != srv {
		t.Fatal("adding a peer should not restart the WireGuard device")
	}
	u2Hex, _ := b64ToHex(u2Pair.Public)
	u1Hex, _ := b64ToHex(u1Pair.Public)
	ipc, err := srv.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ipc, u1Hex) || !strings.Contains(ipc, u2Hex) || !strings.Contains(ipc, "allowed_ip=10.8.0.3/32") {
		t.Fatalf("unexpected ipc peers after add:\n%s", ipc)
	}

	// 5. Remove u1 live: device stays up, u1 removed from IpcGet, and u1's open TCP connection is kicked.
	apply(makeDaemon(0, u2))
	if rt.servers["wg0"] != srv {
		t.Fatal("removing a peer should not restart the WireGuard device")
	}
	ipc, err = srv.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ipc, u1Hex) || !strings.Contains(ipc, u2Hex) {
		t.Fatalf("unexpected ipc peers after remove:\n%s", ipc)
	}

	// Kicked TCP connection should see EOF/error promptly.
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := tc.Write([]byte("after-kick")); err == nil {
		buf := make([]byte, 16)
		if _, rerr := tc.Read(buf); rerr == nil {
			t.Fatal("expected kicked user's TCP connection to be closed")
		}
	}
	_ = tc.Close()

	// 6. Stop and Restart.
	if err := rt.Stop(); err != nil {
		t.Fatal(err)
	}
	if len(rt.servers) != 0 {
		t.Fatal("expected no running servers after Stop")
	}
	if err := rt.Restart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rt.servers["wg0"] == nil {
		t.Fatal("expected wg0 running after Restart")
	}
}
