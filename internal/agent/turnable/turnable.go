// Package turnable runs Turnable servers: tunnels that hide inside a call on a platform such as VK. Each inbound is one
// server, and users and destinations change on a running server without dropping anyone else.
package turnable

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"reflect"
	"slices"
	"sync"

	tconfig "github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/version"

	"frostbite/internal/agent/logs"
	"frostbite/internal/link"
	"frostbite/internal/spec"
	"frostbite/internal/tunnel"
)

// instance is a running Turnable server, as far as the runtime cares.
type instance interface {
	Stop() error
	CollectUsage() map[string]engine.Usage
	Users() []engine.UserStats
	KickUser(uuid string) int
	KickUserRoutes(uuid string, routes map[string]bool) int
}

// starter brings up a server that reads its users and routes from prov.
type starter func(tag string, cfg tconfig.ServerConfig, prov *providers.RawProvider, log *slog.Logger) (instance, error)

// Runtime is the Turnable daemon.
type Runtime struct {
	logs  *logs.Ring
	start starter

	mu      sync.Mutex
	servers map[string]*server
	last    spec.Daemon
	pending map[string]link.Usage // billed traffic not reported yet, by user label
}

// server is one running inbound.
type server struct {
	shape string // the server config, any change to it needs a restart
	inst  instance
	prov  *providers.RawProvider

	bill   bool // whether traffic is reported, see spec.Options.TBill
	routes map[string]providers.Route
	users  map[string]providers.User // who may connect, by uuid
	labels map[string]string         // every uuid seen on this server, so the last traffic of a removed user is still booked
}

// New creates a runtime.
func New() *Runtime {
	return &Runtime{logs: logs.NewRing(1000), start: startServer, servers: map[string]*server{}, pending: map[string]link.Usage{}}
}

// Kind is the core this runtime drives.
func (r *Runtime) Kind() string { return "turnable" }

// CoreVersion identifies the Turnable build.
func (r *Runtime) CoreVersion() string { return "turnable " + version.String() }

func (r *Runtime) logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	slog.Info("turnable: " + msg)
	fmt.Fprintf(r.logs, "%s\n", msg)
}

// Apply starts, updates and stops servers to match d. Users who lose access are cut off, everyone else stays connected.
func (r *Runtime) Apply(_ context.Context, d spec.Daemon, _ []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = d

	var failed []error
	want := map[string]tconfig.ServerConfig{}
	shapes := map[string]string{}
	for _, in := range d.Inbounds {
		if in.Protocol != spec.ProtoTurnable {
			continue
		}
		cfg, err := tunnel.Config(in)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", in.Tag, err))
			continue
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		want[in.Tag], shapes[in.Tag] = cfg, string(raw)
	}
	// servers that go away or change stop before any starts, so a renamed or moved inbound can take their port
	for tag, s := range r.servers {
		if shapes[tag] != s.shape {
			r.stop(tag, s)
		}
	}

	for _, in := range d.Inbounds {
		cfg, ok := want[in.Tag]
		if !ok {
			continue
		}
		if s, ok := r.servers[in.Tag]; ok {
			if err := r.sync(s, in); err != nil {
				failed = append(failed, fmt.Errorf("%s: %w", in.Tag, err))
			}
			continue
		}
		s, err := r.launch(in, cfg, shapes[in.Tag], d.Log.Level)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", in.Tag, err))
			continue
		}
		r.servers[in.Tag] = s
		r.logf("%s: serving on %s", in.Tag, cfg.ListenAddr)
	}
	return errors.Join(failed...)
}

// launch starts a server for an inbound.
func (r *Runtime) launch(in spec.Inbound, cfg tconfig.ServerConfig, shape, level string) (*server, error) {
	s := &server{
		shape: shape, prov: &providers.RawProvider{},
		routes: map[string]providers.Route{}, users: map[string]providers.User{}, labels: map[string]string{},
	}
	if err := r.sync(s, in); err != nil {
		return nil, err
	}

	lvl := slog.LevelInfo
	if level == "debug" {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(io.MultiWriter(r.logs, os.Stderr), &slog.HandlerOptions{Level: lvl}))
	inst, err := r.start(in.Tag, cfg, s.prov, log)
	if err != nil {
		return nil, err
	}
	s.inst = inst
	return s, nil
}

// stop shuts a server down and forgets it, keeping the traffic it had not reported.
func (r *Runtime) stop(tag string, s *server) {
	if err := s.inst.Stop(); err != nil {
		r.logf("%s: stopping: %v", tag, err)
	}
	r.collect(s)
	delete(r.servers, tag)
	r.logf("%s: stopped", tag)
}

// collect moves a server's traffic into what is waiting to be reported.
func (r *Runtime) collect(s *server) {
	if s.inst == nil {
		return
	}
	for id, u := range s.inst.CollectUsage() {
		if label, ok := s.labels[id]; ok && s.bill {
			cur := r.pending[label]
			cur.Up += u.Up
			cur.Down += u.Down
			r.pending[label] = cur
		}
	}
}

// sync makes a server's destinations and users match the inbound, then cuts off whatever lost access.
func (r *Runtime) sync(s *server, in spec.Inbound) error {
	// traffic so far is booked under the billing switch it happened under
	r.collect(s)
	s.bill = in.Options.TBill

	var failed []error
	routes := map[string]providers.Route{}
	for _, route := range tunnel.Routes(in) {
		if old, ok := s.routes[route.ID]; !ok || !reflect.DeepEqual(old, route) {
			if err := s.prov.AddRoute(&route); err != nil {
				failed = append(failed, fmt.Errorf("destination %s: %w", route.ID, err))
				continue
			}
		}
		routes[route.ID] = route
	}

	users := map[string]providers.User{}
	for _, u := range in.Users {
		user, ok := tunnel.User(in, u)
		if !ok {
			continue
		}
		s.labels[user.UUID] = u.Name
		if old, ok := s.users[user.UUID]; !ok || !reflect.DeepEqual(old, user) {
			if err := s.prov.AddUser(&user); err != nil {
				// someone whose access cannot be written down gets none
				failed = append(failed, fmt.Errorf("user %s: %w", u.Name, err))
				continue
			}
		}
		users[user.UUID] = user
	}

	// access is withdrawn before anyone is kicked, so they cannot come straight back
	for id := range s.users {
		if _, ok := users[id]; !ok {
			_ = s.prov.DeleteUser(id)
		}
	}
	for id := range s.routes {
		if _, ok := routes[id]; !ok {
			_ = s.prov.DeleteRoute(id)
		}
	}
	if s.inst != nil {
		s.kick(in.Tag, users, routes)
	}
	s.users, s.routes = users, routes
	return errors.Join(failed...)
}

// kick cuts off the tunnels of users who lost their access, their platform or some of their destinations.
func (s *server) kick(tag string, users map[string]providers.User, routes map[string]providers.Route) {
	for id, old := range s.users {
		now, ok := users[id]
		if !ok || !containsAll(now.Servers[tag].Allowed, old.Servers[tag].Allowed) {
			s.inst.KickUser(id)
			continue
		}
		lost := map[string]bool{}
		for _, route := range old.Routes.Allowed {
			// a destination that moved is lost too, the open tunnel still leads to the old place
			before, after := s.routes[route], routes[route]
			if !slices.Contains(now.Routes.Allowed, route) || before.Target != after.Target || before.Socket != after.Socket {
				lost[route] = true
			}
		}
		if len(lost) > 0 {
			s.inst.KickUserRoutes(id, lost)
		}
	}
}

func containsAll(have, want []string) bool {
	return !slices.ContainsFunc(want, func(v string) bool { return !slices.Contains(have, v) })
}

// Stats returns usage since the last call and who is connected now. Servers that are not billed report no usage.
func (r *Runtime) Stats(context.Context) (link.Stats, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	online := map[string][]string{}
	for _, s := range r.servers {
		r.collect(s)
		for _, u := range s.inst.Users() {
			label, ok := s.labels[u.UUID]
			if !ok || !u.Online {
				continue
			}
			for _, ip := range u.IPs {
				if !slices.Contains(online[label], ip) {
					online[label] = append(online[label], ip)
				}
			}
		}
	}
	st := link.Stats{Users: maps.Clone(r.pending), Online: online}
	clear(r.pending)
	return st, nil
}

// Restart drops every tunnel and starts the servers again.
func (r *Runtime) Restart(ctx context.Context) error {
	r.mu.Lock()
	for tag, s := range r.servers {
		r.stop(tag, s)
	}
	last := r.last
	r.mu.Unlock()
	return r.Apply(ctx, last, nil)
}

// Logs returns the tail of the log.
func (r *Runtime) Logs(lines int) string { return r.logs.Tail(lines) }

// Stop shuts every server down until the panel configures the daemon again.
func (r *Runtime) Stop() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for tag, s := range r.servers {
		r.stop(tag, s)
	}
	return nil
}

// Close stops everything.
func (r *Runtime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for tag, s := range r.servers {
		r.stop(tag, s)
	}
	return nil
}

// startServer runs a real Turnable relay server.
func startServer(tag string, cfg tconfig.ServerConfig, prov *providers.RawProvider, log *slog.Logger) (instance, error) {
	srv := engine.NewTurnableServer(tag, &cfg, prov)
	srv.SetLogger(log)
	if err := srv.Start(); err != nil {
		return nil, err
	}
	return srv, nil
}
