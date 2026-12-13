package wireguard

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"

	"frostbite/internal/link"
)

// tracker counts bytes per user and remembers who is connected. Embedded sing-box calls it for every routed connection.
type tracker struct {
	mu     sync.Mutex
	counts map[string]*userCounter
	live   map[*liveConn]struct{}
}

type userCounter struct {
	up, down atomic.Int64
	active   map[string]int
}

type liveConn struct {
	user, inbound string
	closer        io.Closer
}

func newTracker() *tracker {
	return &tracker{counts: map[string]*userCounter{}, live: map[*liveConn]struct{}{}}
}

var _ adapter.ConnectionTracker = (*tracker)(nil)

func (t *tracker) counter(user string) *userCounter {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.counts[user]
	if c == nil {
		c = &userCounter{active: map[string]int{}}
		t.counts[user] = c
	}
	return c
}

func (t *tracker) open(c *userCounter, ip string) func() {
	t.mu.Lock()
	c.active[ip]++
	t.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			if c.active[ip]--; c.active[ip] <= 0 {
				delete(c.active, ip)
			}
			t.mu.Unlock()
		})
	}
}

func (t *tracker) track(user, inbound string, c io.Closer) func() {
	lc := &liveConn{user: user, inbound: inbound, closer: c}
	t.mu.Lock()
	t.live[lc] = struct{}{}
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		delete(t.live, lc)
		t.mu.Unlock()
	}
}

// kick closes every open connection a user has through an inbound after they lose access.
func (t *tracker) kick(user, inbound string) {
	t.mu.Lock()
	var victims []io.Closer
	for lc := range t.live {
		if lc.user == user && lc.inbound == inbound {
			victims = append(victims, lc.closer)
		}
	}
	t.mu.Unlock()
	for _, c := range victims {
		_ = c.Close()
	}
}

// kickInbound closes every open connection through an inbound.
func (t *tracker) kickInbound(inbound string) {
	t.mu.Lock()
	var victims []io.Closer
	for lc := range t.live {
		if lc.inbound == inbound {
			victims = append(victims, lc.closer)
		}
	}
	t.mu.Unlock()
	for _, c := range victims {
		_ = c.Close()
	}
}

// RoutedConnection wraps a TCP connection with per-user counters and live tracking.
func (t *tracker) RoutedConnection(_ context.Context, conn net.Conn, md adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	user := md.User
	if user == "" {
		return conn
	}
	c := t.counter(user)
	release := t.open(c, md.Source.Addr.String())
	cc := &closeConn{Conn: bufio.NewInt64CounterConn(conn, []*atomic.Int64{&c.up}, []*atomic.Int64{&c.down})}
	untrack := t.track(user, md.Inbound, cc)
	cc.release = func() {
		release()
		untrack()
	}
	return cc
}

// RoutedPacketConnection wraps a UDP packet connection with per-user counters and live tracking.
func (t *tracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, md adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	user := md.User
	if user == "" {
		return conn
	}
	c := t.counter(user)
	release := t.open(c, md.Source.Addr.String())
	pc := &closePacketConn{PacketConn: bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{&c.up}, nil, []*atomic.Int64{&c.down}, nil)}
	untrack := t.track(user, md.Inbound, pc)
	pc.release = func() {
		release()
		untrack()
	}
	return pc
}

// RoutedFlow is only used by tun inbounds, which the embedded egress never creates.
func (t *tracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

// drain returns usage since the previous call and the addresses currently connected.
func (t *tracker) drain() link.Stats {
	t.mu.Lock()
	defer t.mu.Unlock()

	st := link.Stats{Users: map[string]link.Usage{}, Online: map[string][]string{}}
	for user, c := range t.counts {
		up, down := c.up.Swap(0), c.down.Swap(0)
		if up+down > 0 {
			st.Users[user] = link.Usage{Up: up, Down: down}
		}
		if len(c.active) > 0 {
			ips := make([]string, 0, len(c.active))
			for ip := range c.active {
				ips = append(ips, ip)
			}
			st.Online[user] = ips
		}
	}
	return st
}

// dropAll forgets live connections while preserving unreported byte counters.
func (t *tracker) dropAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.counts {
		c.active = map[string]int{}
	}
	t.live = map[*liveConn]struct{}{}
}

type closeConn struct {
	net.Conn
	release func()
}

func (c *closeConn) Close() error {
	c.release()
	return c.Conn.Close()
}

func (c *closeConn) Upstream() any { return c.Conn }

type closePacketConn struct {
	N.PacketConn
	release func()
}

func (c *closePacketConn) Close() error {
	c.release()
	return c.PacketConn.Close()
}

func (c *closePacketConn) Upstream() any { return c.PacketConn }
