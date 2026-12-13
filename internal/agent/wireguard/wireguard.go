// Package wireguard runs the wireguard daemon: native userspace WireGuard (wireguard-go + gVisor netstack) with
// embedded sing-box handling all sniffing, DNS, routing, outbounds, and per-user statistics collection.
package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"

	"frostbite/internal/agent/egress"
	"frostbite/internal/agent/logs"
	corewg "frostbite/internal/core/wireguard"
	"frostbite/internal/keys"
	"frostbite/internal/link"
	"frostbite/internal/spec"
)

// Version identifies this WireGuard agent implementation.
const Version = "1.0.0"

// peerEntry is one authorized WireGuard user on an inbound.
type peerEntry struct {
	name   string
	pubHex string
	ip     string
}

// server is one running WireGuard inbound (wireguard-go device + gVisor netstack).
type server struct {
	tag    string
	cfg    corewg.Inbound
	ns     *netstack
	dev    *device.Device
	ctx    context.Context
	cancel context.CancelFunc

	peersMu sync.RWMutex
	peers   map[string]peerEntry // user name -> peerEntry
	byIP    map[string]string    // tunnel IP -> user name
}

func (s *server) userForIP(ip string) string {
	s.peersMu.RLock()
	defer s.peersMu.RUnlock()
	return s.byIP[ip]
}

// listenPort returns the actual UDP port the WireGuard device is bound to.
func (s *server) listenPort() int {
	ipc, err := s.dev.IpcGet()
	if err != nil {
		return s.cfg.Port
	}
	for line := range strings.SplitSeq(ipc, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return p
			}
		}
	}
	return s.cfg.Port
}

func (s *server) close() {
	s.cancel()
	s.dev.Close()
	_ = s.ns.Close()
}

// Runtime drives the native WireGuard daemon.
type Runtime struct {
	logs  *logs.Ring
	level atomic.Int32

	mu      sync.Mutex
	servers map[string]*server
	cfg     []byte
	want    []byte
	last    *spec.Daemon
	peers   map[string]map[string]peerEntry // inbound tag -> user name -> peerEntry

	egress  *egress.Egress
	tracker *tracker
}

// New creates a WireGuard runtime.
func New() *Runtime {
	r := &Runtime{
		logs:    logs.NewRing(2000),
		servers: map[string]*server{},
		peers:   map[string]map[string]peerEntry{},
		tracker: newTracker(),
	}
	r.level.Store(levelInfo)
	r.egress = egress.New(func(level, msg string) { r.logf(parseLevel(level), "egress: %s", msg) })
	r.egress.SetTracker(r.tracker)
	return r
}

// Kind is the core this runtime drives.
func (r *Runtime) Kind() string { return "wireguard" }

// CoreVersion reports the WireGuard runtime and bundled sing-box version.
func (r *Runtime) CoreVersion() string {
	return "frostbite-wireguard " + Version + " / sing-box " + C.Version
}

const (
	levelDebug int32 = iota
	levelInfo
	levelWarning
	levelError
	levelNone
)

func parseLevel(s string) int32 {
	switch s {
	case "debug":
		return levelDebug
	case "warning":
		return levelWarning
	case "error":
		return levelError
	case "none":
		return levelNone
	}
	return levelInfo
}

var levelNames = [...]string{"debug", "info", "warning", "error"}

func (r *Runtime) logf(level int32, format string, args ...any) {
	if level < r.level.Load() {
		return
	}
	msg := fmt.Sprintf(format, args...)
	switch level {
	case levelDebug:
		slog.Debug("wireguard: " + msg)
	case levelWarning:
		slog.Warn("wireguard: " + msg)
	case levelError:
		slog.Error("wireguard: " + msg)
	default:
		slog.Info("wireguard: " + msg)
	}
	fmt.Fprintf(r.logs, "%s %s %s\n", time.Now().Format("2006/01/02 15:04:05"), levelNames[level], msg)
}

func b64ToHex(k string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte key, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func peersOf(d spec.Daemon) (map[string]map[string]peerEntry, error) {
	out := map[string]map[string]peerEntry{}
	for _, in := range d.Inbounds {
		if in.Protocol != spec.ProtoWireGuard {
			continue
		}
		m := map[string]peerEntry{}
		for _, u := range in.Users {
			if u.Password == "" {
				continue
			}
			pub, err := keys.WireGuardPublic(u.Password)
			if err != nil {
				return nil, fmt.Errorf("inbound %s user %s: %w", in.Tag, u.Name, err)
			}
			pubHex, err := b64ToHex(pub)
			if err != nil {
				return nil, fmt.Errorf("inbound %s user %s: %w", in.Tag, u.Name, err)
			}
			ip, err := spec.WGAddress(in.Options.WGSubnet, u.ID)
			if err != nil {
				return nil, fmt.Errorf("inbound %s user %s: %w", in.Tag, u.Name, err)
			}
			m[u.Name] = peerEntry{name: u.Name, pubHex: pubHex, ip: ip}
		}
		out[in.Tag] = m
	}
	return out, nil
}

// Apply brings the WireGuard devices and embedded sing-box egress in line with d.
// Peer changes are applied live via wireguard-go IpcSet without restarting the device.
func (r *Runtime) Apply(_ context.Context, d spec.Daemon, rendered []byte) error {
	var cfg corewg.Config
	if err := json.Unmarshal(rendered, &cfg); err != nil {
		return fmt.Errorf("bad config: %w", err)
	}
	peers, err := peersOf(d)
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.level.Store(parseLevel(cfg.LogLevel))

	egressErr := r.egress.Apply(egress.Config(cfg.Egress))

	cp := d
	r.last = &cp
	r.want = append([]byte(nil), rendered...)

	err = r.applyLocked(cfg, peers)
	if err == nil {
		r.cfg = append([]byte(nil), rendered...)
	}
	r.peers = peers
	return errors.Join(err, egressErr)
}

func (r *Runtime) applyLocked(cfg corewg.Config, peers map[string]map[string]peerEntry) error {
	want := map[string]corewg.Inbound{}
	for _, ib := range cfg.Inbounds {
		want[ib.Tag] = ib
	}

	// Stop removed or structurally changed inbounds first so ports are freed.
	for tag, srv := range r.servers {
		next, ok := want[tag]
		if !ok || !reflect.DeepEqual(srv.cfg, next) {
			srv.close()
			r.tracker.kickInbound(tag)
			delete(r.servers, tag)
		}
	}

	var failed []error
	for _, ib := range cfg.Inbounds {
		peerMap := peers[ib.Tag]
		if peerMap == nil {
			peerMap = map[string]peerEntry{}
		}
		if srv := r.servers[ib.Tag]; srv != nil {
			if err := r.syncPeers(srv, peerMap); err != nil {
				failed = append(failed, fmt.Errorf("inbound %s: %w", ib.Tag, err))
			}
			continue
		}
		srv, err := r.startInbound(ib, peerMap)
		if err != nil {
			failed = append(failed, fmt.Errorf("inbound %s: %w", ib.Tag, err))
			continue
		}
		r.servers[ib.Tag] = srv
		r.logf(levelInfo, "started wireguard inbound %s on udp :%d (%s)", ib.Tag, srv.listenPort(), ib.Address)
	}
	return errors.Join(failed...)
}

func (r *Runtime) startInbound(ib corewg.Inbound, peers map[string]peerEntry) (*server, error) {
	privHex, err := b64ToHex(ib.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("bad private key: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &server{
		tag:    ib.Tag,
		cfg:    ib,
		ctx:    ctx,
		cancel: cancel,
		peers:  map[string]peerEntry{},
		byIP:   map[string]string{},
	}

	ns, err := newNetstack(ib.Tag, ib.Address, ib.MTU, flowHandlers{
		onTCP: func(c net.Conn, src, dst netip.AddrPort) {
			defer c.Close()
			user := srv.userForIP(src.Addr().String())
			if user == "" {
				return
			}
			meta := egress.Meta{
				Inbound:     srv.tag,
				InboundType: spec.ProtoWireGuard,
				User:        user,
				Source:      net.TCPAddrFromAddrPort(src),
				Destination: M.SocksaddrFrom(dst.Addr(), dst.Port()),
			}
			if err := r.egress.RouteConn(srv.ctx, c, meta); err != nil && !errors.Is(err, net.ErrClosed) {
				r.logf(levelDebug, "%s tcp %s -> %s (%s): %v", srv.tag, src, dst, user, err)
			}
		},
		onUDP: func(c N.PacketConn, src, dst netip.AddrPort) {
			defer c.Close()
			user := srv.userForIP(src.Addr().String())
			if user == "" {
				return
			}
			meta := egress.Meta{
				Inbound:     srv.tag,
				InboundType: spec.ProtoWireGuard,
				User:        user,
				Source:      net.UDPAddrFromAddrPort(src),
				Destination: M.SocksaddrFrom(dst.Addr(), dst.Port()),
			}
			if err := r.egress.RoutePackets(srv.ctx, c, meta); err != nil && !errors.Is(err, net.ErrClosed) {
				r.logf(levelDebug, "%s udp %s -> %s (%s): %v", srv.tag, src, dst, user, err)
			}
		},
	})
	if err != nil {
		cancel()
		return nil, err
	}
	srv.ns = ns

	wgLogger := &device.Logger{
		Verbosef: func(format string, args ...any) { r.logf(levelDebug, "%s: "+format, append([]any{ib.Tag}, args...)...) },
		Errorf:   func(format string, args ...any) { r.logf(levelError, "%s: "+format, append([]any{ib.Tag}, args...)...) },
	}
	dev := device.NewDevice(ctx, ns, conn.NewDefaultBind(nil), wgLogger, 0)
	srv.dev = dev

	var conf strings.Builder
	fmt.Fprintf(&conf, "private_key=%s\nlisten_port=%d\n", privHex, ib.Port)
	for _, p := range peers {
		fmt.Fprintf(&conf, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", p.pubHex, p.ip)
		srv.peers[p.name] = p
		srv.byIP[p.ip] = p.name
	}
	if err := dev.IpcSet(conf.String()); err != nil {
		dev.Close()
		_ = ns.Close()
		cancel()
		return nil, fmt.Errorf("configure wireguard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = ns.Close()
		cancel()
		return nil, fmt.Errorf("bring up wireguard device: %w", err)
	}
	return srv, nil
}

// syncPeers applies peer additions, removals, and key/IP updates live via wireguard-go IpcSet.
func (r *Runtime) syncPeers(srv *server, next map[string]peerEntry) error {
	srv.peersMu.Lock()
	var conf strings.Builder
	var removedUsers []string

	// Removals first so a user whose key changed is removed before the new key is added.
	for name, old := range srv.peers {
		nw, ok := next[name]
		if !ok || nw != old {
			fmt.Fprintf(&conf, "public_key=%s\nremove=true\n", old.pubHex)
			removedUsers = append(removedUsers, name)
		}
	}
	for name, nw := range next {
		if old, ok := srv.peers[name]; !ok || old != nw {
			fmt.Fprintf(&conf, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", nw.pubHex, nw.ip)
		}
	}

	if conf.Len() == 0 {
		srv.peersMu.Unlock()
		return nil
	}
	if err := srv.dev.IpcSet(conf.String()); err != nil {
		srv.peersMu.Unlock()
		return fmt.Errorf("update peers: %w", err)
	}

	srv.peers = make(map[string]peerEntry, len(next))
	srv.byIP = make(map[string]string, len(next))
	for name, p := range next {
		srv.peers[name] = p
		srv.byIP[p.ip] = name
	}
	srv.peersMu.Unlock()

	for _, name := range removedUsers {
		r.tracker.kick(name, srv.tag)
	}
	return nil
}

// Restart stops all WireGuard devices and the embedded sing-box egress and starts them again.
func (r *Runtime) Restart(ctx context.Context) error {
	r.mu.Lock()
	want := append([]byte(nil), r.want...)
	last := r.last
	r.stopLocked()
	r.mu.Unlock()
	if len(want) == 0 || last == nil {
		return errors.New("there is no config to run yet")
	}
	return r.Apply(ctx, *last, want)
}

func (r *Runtime) stopLocked() {
	for tag, srv := range r.servers {
		srv.close()
		delete(r.servers, tag)
	}
	_ = r.egress.Close()
	r.tracker.dropAll()
	r.cfg = nil
}

// Stop shuts down all WireGuard devices and the embedded sing-box egress until the panel configures the daemon again.
func (r *Runtime) Stop() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	return nil
}

// Close stops everything for good.
func (r *Runtime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	r.want = nil
	r.last = nil
	return nil
}

// Logs returns the tail of the daemon's logs.
func (r *Runtime) Logs(lines int) string { return r.logs.Tail(lines) }

// Stats returns per-user traffic since the last call and currently connected peers, collected by embedded sing-box.
func (r *Runtime) Stats(context.Context) (link.Stats, error) {
	return r.tracker.drain(), nil
}
