package turnable

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/cloak"
	tconfig "github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/turn"

	"frostbite/internal/spec"
	"frostbite/internal/tunnel"
)

// loopback stands in for a call platform, dialing the gateway over plain UDP.
type loopback struct{ gateway, cloak string }

func (loopback) ID() string             { return "test.loopback" }
func (loopback) SetLogger(*slog.Logger) {}
func (loopback) Open(_ context.Context, req platform.OpenRequest) (platform.Session, error) {
	return loopback{req.Gateway, req.Cloak}, nil
}
func (l loopback) Dial(ctx context.Context) (peer.Peer, error) {
	p, err := turn.DialDirect(l.gateway, peer.Limits{})
	if err != nil {
		return nil, err
	}
	return platform.Cloak(ctx, l.cloak, cloak.Client, p)
}
func (loopback) MaxPeers() int { return 0 }
func (loopback) Close() error  { return nil }

func init() { platform.Handlers.Register(&loopback{}) }

// looped points a platform entry at the loopback platform.
func looped(e tconfig.PlatformEntry) tconfig.PlatformEntry {
	e.Platform = "test.loopback"
	e.Sections = tconfig.Sections{"turn": e.Sections["turn"]}
	return e
}

// echo starts a TCP echo server.
func echo(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func freeAddr(t *testing.T, network string) string {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// connect runs Turnable's own client on a user's link and returns the local address of each destination by id.
func connect(t *testing.T, in spec.Inbound, u spec.User) map[string]string {
	t.Helper()
	link, _, err := tunnel.ClientLink(in, u)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tconfig.ParseClientConfig([]byte(link))
	if err != nil {
		t.Fatal(err)
	}
	target, err := cfg.ResolveChoice(cfg.Choices()[0])
	if err != nil {
		t.Fatal(err)
	}
	target.Entry = looped(target.Entry)

	local, listen := map[string]string{}, []string{}
	for _, r := range target.Routes {
		local[r.ID] = freeAddr(t, "tcp")
		listen = append(listen, local[r.ID])
	}
	client := engine.NewTurnableClient(target)
	if err := client.Start(listen); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Stop() })
	select {
	case ev := <-client.Events():
		if !ev.Connected {
			t.Fatalf("client failed to connect: %v", ev.Err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client never connected")
	}
	return local
}

// open dials a tunnelled destination and proves it echoes.
func open(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if !pings(c) {
		t.Fatalf("no echo through %s", addr)
	}
	return c
}

func pings(c net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		return false
	}
	buf := make([]byte, 4)
	_, err := io.ReadFull(c, buf)
	return err == nil && string(buf) == "ping"
}

// closes waits for a tunnelled connection to be cut.
func closes(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := c.Read(make([]byte, 16))
	if err == nil {
		t.Fatal("the tunnel is still delivering data")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the tunnel was not cut")
	}
}

func TestRevokedAccessCutsLiveTunnels(t *testing.T) {
	r := New()
	r.start = func(tag string, cfg tconfig.ServerConfig, prov *providers.RawProvider, log *slog.Logger) (instance, error) {
		platforms := tconfig.NewPlatformMap()
		for _, id := range cfg.Platforms.IDs() {
			e, _ := cfg.Platforms.Get(id)
			platforms.Set(id, looped(e))
		}
		cfg.Platforms = platforms
		return startServer(tag, cfg, prov, log)
	}
	t.Cleanup(func() { r.Close() })

	gateway := freeAddr(t, "udp")
	_, portText, _ := net.SplitHostPort(gateway)
	port, _ := strconv.Atoi(portText)
	keep, drop := echo(t), echo(t)
	daemon := func(users ...spec.User) spec.Daemon {
		d := inbound(t, users...)
		in := &d.Inbounds[0]
		in.Listen, in.Port = "127.0.0.1", port
		in.Options.TGateway = gateway
		in.Options.TPlatforms = []spec.TurnablePlatformSpec{{ID: "teams", Platform: spec.TurnableVKTeams, Peers: 1}}
		in.Options.TRoutes = []spec.TurnableRouteSpec{{ID: "drop", Target: drop, Socket: "tcp"}, {ID: "keep", Target: keep, Socket: "tcp"}}
		return d
	}
	alice := grant(user(1), []string{"drop", "keep"}, []string{"teams"})
	bob := grant(user(2), []string{"keep"}, []string{"teams"})
	d := daemon(alice, bob)
	apply(t, r, d)

	a, b := connect(t, d.Inbounds[0], alice), connect(t, d.Inbounds[0], bob)
	aliceDrop, bobKeep := open(t, a["drop"]), open(t, b["keep"])

	// alice loses one destination
	apply(t, r, daemon(grant(alice, []string{"keep"}, []string{"teams"}), bob))
	closes(t, aliceDrop)
	if !pings(bobKeep) {
		t.Fatal("someone else's tunnel was cut")
	}

	// bob is deleted
	apply(t, r, daemon(grant(alice, []string{"keep"}, []string{"teams"})))
	closes(t, bobKeep)
	if c, err := net.Dial("tcp", b["keep"]); err == nil {
		defer c.Close()
		if pings(c) {
			t.Fatal("a deleted user got a new tunnel")
		}
	}
}
