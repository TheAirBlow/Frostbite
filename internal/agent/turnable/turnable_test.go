package turnable

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"testing"

	tconfig "github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/engine"

	"frostbite/internal/keys"
	"frostbite/internal/spec"
)

// fake is a server that only remembers what it was asked to do.
type fake struct {
	mu      sync.Mutex
	prov    *providers.RawProvider
	stopped bool
	kicked  []string
	routes  map[string][]string // routes each user was cut off from
	usage   map[string]engine.Usage
	online  []engine.UserStats
}

func (f *fake) Stop() error { f.stopped = true; return nil }
func (f *fake) CollectUsage() map[string]engine.Usage {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.usage
	f.usage = nil
	return u
}
func (f *fake) Users() []engine.UserStats { return f.online }
func (f *fake) KickUser(id string) int    { f.kicked = append(f.kicked, id); return 1 }
func (f *fake) KickUserRoutes(id string, routes map[string]bool) int {
	f.routes[id] = slices.Sorted(maps.Keys(routes))
	return 1
}

// harness starts a runtime on fakes and records every one it creates.
func harness(t *testing.T) (*Runtime, *[]*fake) {
	t.Helper()
	var started []*fake
	r := New()
	r.start = func(_ string, _ tconfig.ServerConfig, prov *providers.RawProvider, _ *slog.Logger) (instance, error) {
		f := &fake{prov: prov, routes: map[string][]string{}}
		started = append(started, f)
		return f, nil
	}
	t.Cleanup(func() { r.Close() })
	return r, &started
}

var (
	pairOnce sync.Once
	pair     keys.TurnablePair
)

// inbound is a daemon with one Turnable inbound that has the destinations "wg" and "web".
func inbound(t *testing.T, users ...spec.User) spec.Daemon {
	t.Helper()
	pairOnce.Do(func() {
		var err error
		if pair, err = keys.Turnable(); err != nil {
			t.Fatal(err)
		}
	})
	in := spec.Inbound{
		Tag: "t", Protocol: spec.ProtoTurnable, Listen: "0.0.0.0", Port: 56000, Users: users,
		Options: spec.Options{
			TRoutes: []spec.TurnableRouteSpec{
				{ID: "wg", Target: "127.0.0.1:51820", Socket: "udp"},
				{ID: "web", Target: "127.0.0.1:8443", Socket: "tcp"},
			},
			TPlatforms: []spec.TurnablePlatformSpec{
				{ID: "teams", Platform: spec.TurnableVKTeams},
				{ID: "vk", Platform: spec.TurnableVK},
			},
			TGateway: "203.0.113.5:56000", TPrivate: pair.Private, TPublic: pair.Public,
		},
	}
	d := spec.Daemon{Kind: "turnable", Inbounds: []spec.Inbound{in}}
	if err := d.Validate(); err != nil {
		t.Fatalf("the inbound under test is not valid: %v", err)
	}
	return d
}

// user may use every destination and platform of the test inbound.
func user(n int) spec.User {
	id, _ := spec.CredentialsFor(spec.ProtoTurnable, "", fmt.Sprintf("00000000-0000-4000-8000-%012d", n), fmt.Sprintf("secret%d", n))
	return grant(spec.User{ID: int64(n), Name: fmt.Sprintf("u%d", n), UUID: id}, []string{"wg", "web"}, []string{"teams", "vk"})
}

// grant replaces what a user may use.
func grant(u spec.User, routes, platforms []string) spec.User {
	u.Tunnel = &spec.TunnelGrant{Routes: map[string]spec.TunnelName{}, Platforms: map[string]string{}}
	for _, r := range routes {
		u.Tunnel.Routes[r] = spec.TunnelName{Name: r + " for " + u.Name}
	}
	for _, p := range platforms {
		u.Tunnel.Platforms[p] = p
	}
	return u
}

// apply applies d and fails the test if it is refused.
func apply(t *testing.T, r *Runtime, d spec.Daemon) {
	t.Helper()
	if err := r.Apply(context.Background(), d, nil); err != nil {
		t.Fatal(err)
	}
}

func TestUsersChangeOnARunningServer(t *testing.T) {
	r, started := harness(t)
	u1, u2 := user(1), user(2)

	apply(t, r, inbound(t, u1))
	if len(*started) != 1 {
		t.Fatalf("expected one server, got %d", len(*started))
	}
	f := (*started)[0]
	got, err := f.prov.GetUser(u1.UUID)
	if err != nil {
		t.Fatalf("the first user should be known: %v", err)
	}
	if !got.Routes.Allows("wg", false) || !got.Routes.Allows("web", false) || !got.Servers["t"].Allows("vk", false) {
		t.Fatalf("access is wrong: %+v", got)
	}

	apply(t, r, inbound(t, u1, u2))
	if _, err := f.prov.GetUser(u2.UUID); err != nil || len(*started) != 1 {
		t.Fatalf("adding a user should not restart the server: %v", err)
	}
	if len(f.kicked)+len(f.routes) != 0 {
		t.Fatalf("nobody lost anything, kicked %v %v", f.kicked, f.routes)
	}

	apply(t, r, inbound(t, u2))
	if len(*started) != 1 || f.stopped {
		t.Fatal("removing a user restarted the server")
	}
	if _, err := f.prov.GetUser(u1.UUID); err == nil {
		t.Fatal("a removed user must not be accepted")
	}
	if !slices.Equal(f.kicked, []string{u1.UUID}) {
		t.Fatalf("the removed user's tunnels should be cut, kicked %v", f.kicked)
	}
}

func TestLosingADestinationOrPlatformCutsTheTunnels(t *testing.T) {
	r, started := harness(t)
	u1, u2 := user(1), user(2)
	apply(t, r, inbound(t, u1, u2))
	f := (*started)[0]

	// a new name costs nothing
	renamed := grant(u1, []string{"wg", "web"}, []string{"teams", "vk"})
	renamed.Tunnel.Routes["wg"] = spec.TunnelName{Name: "other"}
	apply(t, r, inbound(t, renamed, u2))
	if len(f.kicked)+len(f.routes) != 0 {
		t.Fatalf("renaming kicked %v %v", f.kicked, f.routes)
	}

	apply(t, r, inbound(t, grant(u1, []string{"wg"}, []string{"teams", "vk"}), u2))
	if !slices.Equal(f.routes[u1.UUID], []string{"web"}) || len(f.routes) != 1 || len(f.kicked) != 0 {
		t.Fatalf("only the lost destination should be cut: %v %v", f.routes, f.kicked)
	}
	got, _ := f.prov.GetUser(u1.UUID)
	if got.Routes.Allows("web", false) {
		t.Fatal("the destination can still be opened")
	}

	apply(t, r, inbound(t, grant(u1, []string{"wg"}, []string{"teams"}), u2))
	if !slices.Equal(f.kicked, []string{u1.UUID}) {
		t.Fatalf("a lost platform should end the user's sessions, kicked %v", f.kicked)
	}

	// someone left with nothing is removed altogether
	f.kicked = nil
	apply(t, r, inbound(t, grant(u1, nil, []string{"teams"}), u2))
	if _, err := f.prov.GetUser(u1.UUID); err == nil || !slices.Equal(f.kicked, []string{u1.UUID}) {
		t.Fatalf("a user without destinations should be gone, kicked %v", f.kicked)
	}
}

func TestDestinationsChangeOnARunningServer(t *testing.T) {
	r, started := harness(t)
	u1, u2 := user(1), grant(user(2), []string{"wg"}, []string{"teams"})
	apply(t, r, inbound(t, u1, u2))
	f := (*started)[0]

	moved := inbound(t, u1, u2)
	moved.Inbounds[0].Options.TRoutes[1].Target = "127.0.0.1:9000"
	apply(t, r, moved)
	if len(*started) != 1 {
		t.Fatal("moving a destination restarted the server")
	}
	if rt, err := f.prov.GetRoute("web"); err != nil || rt.Target != "127.0.0.1:9000" {
		t.Fatalf("the destination did not move: %+v %v", rt, err)
	}
	if !slices.Equal(f.routes[u1.UUID], []string{"web"}) || len(f.routes) != 1 {
		t.Fatalf("tunnels to the old address should be cut, and only those: %v", f.routes)
	}

	clear(f.routes)
	dropped := inbound(t, grant(u1, []string{"wg"}, []string{"teams", "vk"}), u2)
	dropped.Inbounds[0].Options.TRoutes = dropped.Inbounds[0].Options.TRoutes[:1]
	apply(t, r, dropped)
	if _, err := f.prov.GetRoute("web"); err == nil || len(*started) != 1 {
		t.Fatal("the removed destination is still served")
	}
	if !slices.Equal(f.routes[u1.UUID], []string{"web"}) || len(f.routes) != 1 {
		t.Fatalf("tunnels to a removed destination should be cut: %v", f.routes)
	}
}

func TestServerSettingsRestartTheServer(t *testing.T) {
	r, started := harness(t)
	d := inbound(t, user(1))
	apply(t, r, d)
	d.Inbounds[0].Options.TPlatforms[0].Peers = 3
	apply(t, r, d)
	if len(*started) != 2 || !(*started)[0].stopped {
		t.Fatalf("a changed platform should replace the server, started %d", len(*started))
	}
	d.Inbounds[0].Options.TGateway = "203.0.113.6:56000"
	apply(t, r, d)
	if len(*started) != 3 {
		t.Fatalf("a changed gateway should replace the server, started %d", len(*started))
	}
}

func TestRemovedInboundStopsItsServer(t *testing.T) {
	r, started := harness(t)
	apply(t, r, inbound(t, user(1)))
	apply(t, r, spec.Daemon{Kind: "turnable"})
	if !(*started)[0].stopped {
		t.Fatal("the server should stop when its inbound goes")
	}
}

// billed turns on billing for every inbound of d.
func billed(d spec.Daemon) spec.Daemon {
	for i := range d.Inbounds {
		d.Inbounds[i].Options.TBill = true
	}
	return d
}

func TestStatsAreBookedByLabel(t *testing.T) {
	r, started := harness(t)
	u1, u2 := user(1), user(2)
	apply(t, r, billed(inbound(t, u1, u2)))
	f := (*started)[0]
	f.usage = map[string]engine.Usage{u1.UUID: {Up: 10, Down: 20}, "stranger": {Up: 1}}
	f.online = []engine.UserStats{{UUID: u1.UUID, Online: true, IPs: []string{"1.2.3.4"}}, {UUID: u2.UUID, Online: false}}

	st, err := r.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Users["u1"]; got.Up != 10 || got.Down != 20 {
		t.Fatalf("usage should land on the label: %+v", st.Users)
	}
	if len(st.Users) != 1 {
		t.Fatalf("traffic of an unknown id must not be booked: %+v", st.Users)
	}
	if len(st.Online["u1"]) != 1 || len(st.Online["u2"]) != 0 {
		t.Fatalf("online is wrong: %v", st.Online)
	}

	// the traffic a user left behind is still counted after they are removed
	f.usage = map[string]engine.Usage{u1.UUID: {Up: 5}}
	apply(t, r, billed(inbound(t, u2)))
	st, _ = r.Stats(context.Background())
	if st.Users["u1"].Up != 5 {
		t.Fatalf("the last traffic of a removed user was lost: %+v", st.Users)
	}
}

func TestTrafficSurvivesARestart(t *testing.T) {
	r, started := harness(t)
	u1 := user(1)
	d := billed(inbound(t, u1))
	apply(t, r, d)
	(*started)[0].usage = map[string]engine.Usage{u1.UUID: {Up: 9}}
	d.Inbounds[0].Options.TGrace = "2m"
	apply(t, r, d)

	st, _ := r.Stats(context.Background())
	if len(*started) != 2 || st.Users["u1"].Up != 9 {
		t.Fatalf("traffic of the replaced server was lost: %+v", st.Users)
	}
	if st, _ = r.Stats(context.Background()); len(st.Users) != 0 {
		t.Fatalf("traffic was reported twice: %+v", st.Users)
	}
}

func TestTrafficIsNotBilledUnlessEnabled(t *testing.T) {
	r, started := harness(t)
	u1 := user(1)
	apply(t, r, inbound(t, u1))
	f := (*started)[0]
	f.usage = map[string]engine.Usage{u1.UUID: {Up: 10, Down: 20}}
	f.online = []engine.UserStats{{UUID: u1.UUID, Online: true, IPs: []string{"1.2.3.4"}}}

	st, _ := r.Stats(context.Background())
	if len(st.Users) != 0 {
		t.Fatalf("traffic was booked with billing off: %+v", st.Users)
	}
	if len(st.Online["u1"]) != 1 {
		t.Fatalf("online must still be reported: %v", st.Online)
	}

	// turning billing on keeps the server running and only counts traffic from then on
	f.usage = map[string]engine.Usage{u1.UUID: {Up: 100}}
	apply(t, r, billed(inbound(t, u1)))
	if len(*started) != 1 || f.stopped {
		t.Fatal("switching billing restarted the server")
	}
	f.usage = map[string]engine.Usage{u1.UUID: {Up: 7}}
	st, _ = r.Stats(context.Background())
	if st.Users["u1"].Up != 7 {
		t.Fatalf("traffic is not booked with billing on: %+v", st.Users)
	}
}

func TestRenamedInboundStopsTheOldServerFirst(t *testing.T) {
	r, started := harness(t)
	start := r.start
	r.start = func(tag string, cfg tconfig.ServerConfig, prov *providers.RawProvider, log *slog.Logger) (instance, error) {
		for _, f := range *started {
			if !f.stopped {
				t.Fatal("a server started while another still held the port")
			}
		}
		return start(tag, cfg, prov, log)
	}
	d := inbound(t, user(1))
	apply(t, r, d)
	d.Inbounds[0].Tag = "t-renamed"
	apply(t, r, d)
	if len(*started) != 2 {
		t.Fatalf("started %d servers, want 2", len(*started))
	}
}
