package api

import (
	"cmp"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// peerHeader and hostHeader are set by the web server, which is the only thing in front of the panel.
const (
	peerHeader = "X-Frostbite-Peer"
	hostHeader = "X-Frostbite-Host"
)

// networkSettings is where the panel lives and which proxies may say otherwise.
type networkSettings struct {
	BaseURL        string   `json:"base_url"` // address of the whole panel, empty to take it from the request
	SubURL         string   `json:"sub_url"`  // separate base for subscription links, empty for the panel's
	TrustedProxies []string `json:"trusted_proxies"`
	TrustIP        bool     `json:"trust_ip"`
	IPHeaders      []string `json:"ip_headers"`
	TrustPrefix    bool     `json:"trust_prefix"`
	PrefixHeaders  []string `json:"prefix_headers"`
	TrustHost      bool     `json:"trust_host"`
	HostHeaders    []string `json:"host_headers"`
	ProtoHeaders   []string `json:"proto_headers"`
}

var (
	headerName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	// the prefix is written into the user page, so only plain path segments pass
	pathPrefix = regexp.MustCompile(`^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$`)
)

// builtinNetwork trusts loopback and private ranges, which cover Docker networks.
func builtinNetwork() networkSettings {
	return networkSettings{
		TrustedProxies: []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"},
		TrustIP:        true,
		// X-Real-IP goes first: a proxy that only sets it passes a visitor's X-Forwarded-For through
		IPHeaders:   []string{"X-Real-IP", "X-Forwarded-For"},
		TrustPrefix: true, PrefixHeaders: []string{"X-Forwarded-Prefix", "X-Script-Name"},
		TrustHost: true, HostHeaders: []string{"X-Forwarded-Host"},
		ProtoHeaders: []string{"X-Forwarded-Proto", "X-Forwarded-Scheme"},
	}
}

// defaultNetwork is the built in settings with whatever the environment overrides.
func (s *Server) defaultNetwork() networkSettings {
	n := builtinNetwork()
	env := s.Config.Network
	n.BaseURL, n.SubURL = s.Config.Server.PublicURL, env.SubURL
	for _, o := range []struct {
		raw string
		dst *[]string
	}{
		{env.TrustedProxies, &n.TrustedProxies}, {env.IPHeaders, &n.IPHeaders}, {env.PrefixHeaders, &n.PrefixHeaders},
		{env.HostHeaders, &n.HostHeaders}, {env.ProtoHeaders, &n.ProtoHeaders},
	} {
		if list := strings.FieldsFunc(o.raw, func(r rune) bool { return r == ',' || r == ' ' }); len(list) > 0 {
			*o.dst = list
		}
	}
	if err := n.clean(); err != nil {
		slog.Warn("network: invalid environment settings, using the built in ones", "err", err)
		return builtinNetwork()
	}
	return n
}

// fieldErr is a rejected setting and the field it belongs to.
type fieldErr struct{ field, msg string }

func (e fieldErr) Error() string { return e.field + ": " + e.msg }

// clean normalises the settings and reports the first one that makes no sense.
func (n *networkSettings) clean() error {
	var good bool
	if n.BaseURL, good = cleanURL(n.BaseURL); !good {
		return fieldErr{"base_url", urlHelp}
	}
	if n.SubURL, good = cleanURL(strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(n.SubURL), "/"), "/u")); !good {
		return fieldErr{"sub_url", urlHelp}
	}
	for i, p := range n.TrustedProxies {
		if _, err := parseRange(p); err != nil {
			return fieldErr{"trusted_proxies", p + " is not an address or a range"}
		}
		n.TrustedProxies[i] = strings.TrimSpace(p)
	}
	for _, h := range []struct {
		field string
		names []string
	}{
		{"ip_headers", n.IPHeaders}, {"prefix_headers", n.PrefixHeaders},
		{"host_headers", n.HostHeaders}, {"proto_headers", n.ProtoHeaders},
	} {
		for _, name := range h.names {
			if !headerName.MatchString(name) || strings.HasPrefix(strings.ToLower(name), "x-frostbite-") {
				return fieldErr{h.field, name + " cannot be used as a header name"}
			}
		}
	}
	return nil
}

const urlHelp = "enter an http or https address, its path made of letters, digits and . _ ~ -"

// cleanURL normalises a base address, which may be empty.
func cleanURL(raw string) (string, bool) {
	if raw = strings.TrimSpace(raw); raw == "" {
		return "", true
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	path := strings.TrimRight(u.Path, "/")
	if path != "" && !pathPrefix.MatchString(path) {
		return "", false
	}
	return u.Scheme + "://" + u.Host + path, true
}

// pathOf is the path of a base address, empty at the root.
func pathOf(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

// parseRange reads a CIDR range or a single address.
func parseRange(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// parseIP reads an address as proxies write it, with or without a port.
func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return a.Unmap(), err == nil
}

func (n networkSettings) trusts(a netip.Addr) bool {
	return slices.ContainsFunc(n.TrustedProxies, func(p string) bool {
		r, err := parseRange(p)
		return err == nil && r.Contains(a)
	})
}

// forwarding is what a request says about itself once untrusted headers are dropped.
type forwarding struct {
	Peer     string `json:"peer"` // whatever connected to the web server
	Trusted  bool   `json:"peer_trusted"`
	ClientIP string `json:"client_ip"`
	IPHeader string `json:"ip_header"` // the header the client address came from
	Prefix   string `json:"prefix"`
	// Host and Proto are only set when a trusted proxy forwarded them
	Host     string `json:"-"`
	Proto    string `json:"-"`
	ownHost  string
	ownProto string
}

// resolve applies the settings to one request.
func (n networkSettings) resolve(r *http.Request) forwarding {
	peer, _ := parseIP(r.RemoteAddr)
	host := r.Host
	// only a web server on a private network may speak for someone else
	if peer.IsLoopback() || peer.IsPrivate() {
		if a, good := parseIP(r.Header.Get(peerHeader)); good {
			peer = a
		}
		if h := r.Header.Get(hostHeader); h != "" {
			host = h
		}
	}
	f := forwarding{ownHost: host, ownProto: "http"}
	if r.TLS != nil {
		f.ownProto = "https"
	}
	if !peer.IsValid() {
		return f
	}
	f.Peer, f.ClientIP = peer.String(), peer.String()
	if f.Trusted = n.trusts(peer); !f.Trusted {
		return f
	}
	if n.TrustIP {
		f.ClientIP, f.IPHeader = n.clientOf(r.Header, f.ClientIP)
	}
	if n.TrustPrefix {
		if p := strings.TrimRight(firstHeader(r.Header, n.PrefixHeaders), "/"); pathPrefix.MatchString(p) {
			f.Prefix = p
		}
	}
	if n.TrustHost {
		if h := firstHeader(r.Header, n.HostHeaders); h != "" {
			f.Host = h
		}
		if p := strings.ToLower(firstHeader(r.Header, n.ProtoHeaders)); p == "http" || p == "https" {
			f.Proto = p
		}
	}
	return f
}

// address is the base a request is served under: the configured one, with whatever trusted headers override.
// otherHost reports that the request came in on a host other than the configured one.
func (n networkSettings) address(f forwarding) (base string, otherHost bool) {
	u, err := url.Parse(n.BaseURL)
	if err != nil || n.BaseURL == "" {
		return cmp.Or(f.Proto, f.ownProto) + "://" + cmp.Or(f.Host, f.ownHost) + f.Prefix, false
	}
	if f.Host != "" && !strings.EqualFold(f.Host, u.Host) {
		// the path belongs to the configured host
		u.Host, u.Path, otherHost = f.Host, "", true
	}
	u.Scheme = cmp.Or(f.Proto, u.Scheme)
	if f.Prefix != "" {
		u.Path = f.Prefix
	}
	return u.String(), otherHost
}

// linkBase is the address subscription links start with. A visit through another address keeps that one.
func (n networkSettings) linkBase(f forwarding) string {
	base, otherHost := n.address(f)
	switch {
	case n.SubURL == "":
		return base
	case otherHost, f.Prefix != "" && f.Prefix != pathOf(n.SubURL) && base != n.BaseURL:
		return base
	}
	return n.SubURL
}

// clientOf takes the nearest address that is not a trusted proxy, trying each header in order.
func (n networkSettings) clientOf(h http.Header, peer string) (ip, header string) {
	ip = peer
	for _, name := range n.IPHeaders {
		list := strings.Split(strings.Join(h.Values(name), ","), ",")
		for i := len(list) - 1; i >= 0; i-- {
			a, good := parseIP(list[i])
			if !good {
				break
			}
			ip, header = a.String(), name
			if !n.trusts(a) {
				return ip, header
			}
		}
	}
	return ip, header
}

// firstHeader returns the first value of the first of these headers that is set.
func firstHeader(h http.Header, names []string) string {
	for _, name := range names {
		if v, _, _ := strings.Cut(h.Get(name), ","); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// networkCache keeps the settings that every request needs out of the database for a moment.
type networkCache struct {
	mu  sync.Mutex
	val networkSettings
	at  time.Time
}

func (s *Server) network(ctx context.Context) networkSettings {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	if time.Since(s.net.at) < 5*time.Second {
		return s.net.val
	}
	n := s.defaultNetwork()
	if s.Queries != nil {
		if err := s.loadSetting(ctx, "network", &n); err != nil {
			slog.Warn("network: reading settings failed", "err", err)
		}
	}
	s.net.val, s.net.at = n, time.Now()
	return n
}

// clientIP is the caller's address as far as the trusted proxies can tell.
func (s *Server) clientIP(r *http.Request) string {
	return s.network(r.Context()).resolve(r).ClientIP
}

// SubBase is where subscription links point when no request says otherwise, empty if neither address is set.
func (s *Server) SubBase(ctx context.Context) string {
	n := s.network(ctx)
	return cmp.Or(n.SubURL, n.BaseURL)
}

// publicURL is how daemons and users reach the panel.
func (s *Server) publicURL(r *http.Request) string {
	n := s.network(r.Context())
	base, _ := n.address(n.resolve(r))
	return base
}

// subLink is a user's subscription address.
func (s *Server) subLink(r *http.Request, token string) string {
	n := s.network(r.Context())
	return n.linkBase(n.resolve(r)) + "/u/" + token
}

// proxyInfo tells the web server which path its pages are served under.
func (s *Server) proxyInfo(w http.ResponseWriter, r *http.Request) {
	n := s.network(r.Context())
	base, _ := n.address(n.resolve(r))
	ok(w, map[string]string{"prefix": pathOf(base), "base_path": pathOf(n.BaseURL)})
}

type networkView struct {
	networkSettings
	Defaults  networkSettings `json:"defaults"`
	Request   forwarding      `json:"request"`
	PublicURL string          `json:"public_url"`
}

func (s *Server) networkView(r *http.Request, n networkSettings) networkView {
	return networkView{networkSettings: n, Defaults: s.defaultNetwork(), Request: n.resolve(r), PublicURL: s.publicURL(r)}
}

// getNetwork returns the network settings and how this very request was read.
func (s *Server) getNetwork(w http.ResponseWriter, r *http.Request) {
	ok(w, s.networkView(r, s.network(r.Context())))
}

// putNetwork saves the network settings.
func (s *Server) putNetwork(w http.ResponseWriter, r *http.Request) {
	var n networkSettings
	if err := decode(r, &n); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := n.clean(); err != nil {
		e := err.(fieldErr)
		invalid(w, e.field, e.msg)
		return
	}
	cur := s.network(r.Context())
	if err := s.saveSetting(r.Context(), "network", n); err != nil {
		internalError(w, err)
		return
	}
	s.net.mu.Lock()
	s.net.at = time.Time{}
	s.net.mu.Unlock()
	s.auditChange(r, "settings.network", strconv.Itoa(len(n.TrustedProxies))+" trusted ranges", cur, n)
	ok(w, s.networkView(r, n))
}
