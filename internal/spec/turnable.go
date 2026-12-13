package spec

import (
	"crypto/mlkem"
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TurnableRoute is the id the single route of an older, flat inbound gets.
const TurnableRoute = "main"

// Call platforms Turnable can hide a tunnel in.
const (
	TurnableVK      = "vk"
	TurnableVKTeams = "vkteams"
)

// Turnable defaults, used when an option is left empty.
const (
	TurnablePeers = 10
	TurnableCloak = "srtp"
)

// TurnableMaxRoutes is the most destinations a client link can carry.
const TurnableMaxRoutes = 254

// TurnablePlatformSpec is one call platform a client can reach the server through.
type TurnablePlatformSpec struct {
	ID            string  `json:"id"`
	Platform      string  `json:"platform"`                 // vk or vkteams
	Name          string  `json:"name,omitempty"`           // a template, see PlatformNamePlaceholders; empty shows the id
	Priority      int     `json:"priority,omitempty"`       // apps that pick on their own prefer the higher one
	Peers         int     `json:"peers,omitempty"`          // peer connections per session, TurnablePeers when empty
	SignalingOnly bool    `json:"signaling_only,omitempty"` // only carries other platforms' handshakes, never data
	Squads        []int64 `json:"squads,omitempty"`         // who may use it, everyone on the inbound when empty
}

// TurnableRouteSpec is one destination a Turnable tunnel can lead to. A client asks for it by its id.
type TurnableRouteSpec struct {
	ID             string           `json:"id"`
	Name           string           `json:"name,omitempty"`            // shown in Turnable, a template, see RouteNamePlaceholders
	VpnRemark      string           `json:"vpn_remark,omitempty"`      // shown in VPN apps, defaults to the host's VPN remark, see RouteNamePlaceholders
	Target         string           `json:"target"`                    // host:port, defaults to the inbound's address for the "inbound" kind
	TargetOverride bool             `json:"target_override,omitempty"` // inbound kind: keep Target as entered instead of following the inbound
	Socket  string           `json:"socket"`            // tcp or udp
	Combine *TurnableCombine `json:"combine,omitempty"` // how a link with several destinations is named
	Squads  []int64          `json:"squads,omitempty"`  // who may use it, everyone on the inbound when empty

	// What apps other than Turnable itself are given for this destination.
	Kind      string `json:"kind,omitempty"`       // external (the default), inbound or custom
	InboundID int64  `json:"inbound_id,omitempty"` // inbound kind: the inbound the tunnel leads to
	URL       string `json:"url,omitempty"`        // custom kind: a link template, see RouteURLVars
	LocalPort int    `json:"local_port,omitempty"` // where the Turnable app listens on the device
}

// Ways of naming a link that carries several destinations.
const (
	CombineConcat = "concat" // join every destination's name
	CombineFirst  = "first"  // take the name of the highest priority one
	CombineForce  = "force"  // use a fixed name
)

// TurnableCombine names a link with several destinations. The highest priority destination that has one decides.
type TurnableCombine struct {
	Strategy  string `json:"strategy,omitempty"` // concat when empty
	Delimiter string `json:"delimiter,omitempty"`
	Priority  int    `json:"priority,omitempty"`
	Override  string `json:"override,omitempty"` // force: a template, see RouteNamePlaceholders
}

// Kinds of route, by what other apps get.
const (
	RouteExternal = "external" // nothing, only Turnable apps see it
	RouteInbound  = "inbound"  // the link of one of the panel's own inbounds
	RouteCustom   = "custom"   // a link written by hand
)

// TunnelGrant is what one user may use on a Turnable server, with the names their apps show.
type TunnelGrant struct {
	Routes    map[string]TunnelName `json:"routes"`    // by route id
	Platforms map[string]string     `json:"platforms"` // display name by platform entry id
}

// TunnelName is a destination's name as one user sees it.
type TunnelName struct {
	Name      string `json:"name"`
	Strategy  string `json:"strategy,omitempty"` // empty leaves the combined name to other destinations
	Delimiter string `json:"delimiter,omitempty"`
	Priority  int    `json:"priority,omitempty"`
	Override  string `json:"override,omitempty"`
}

// IsLocal reports whether apps other than Turnable are given a link for the route.
func (r TurnableRouteSpec) IsLocal() bool { return r.Kind == RouteInbound || r.Kind == RouteCustom }

var turnableID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Split breaks the destination into a host and a port.
func (r TurnableRouteSpec) Split() (string, int, error) {
	host, port, err := net.SplitHostPort(r.Target)
	if err != nil {
		return "", 0, fmt.Errorf("the destination must look like host:port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("the destination port %q is not valid", port)
	}
	if host == "" || strings.ContainsAny(host, "/ \t\r\n") || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		return "", 0, fmt.Errorf("the destination host %q is not valid", host)
	}
	return host, n, nil
}

// TurnableRoutes lists the destinations of an inbound. Inbounds saved before routes existed carry a single flat
// destination, which comes out as the route "main".
func (o Options) TurnableRoutes() []TurnableRouteSpec {
	if len(o.TRoutes) > 0 {
		return slices.Clone(o.TRoutes)
	}
	if o.TTarget == "" && o.TSocket == "" {
		return nil
	}
	return []TurnableRouteSpec{{ID: TurnableRoute, Target: o.TTarget, Socket: o.TSocket}}
}

// TurnablePlatforms lists the platforms of an inbound with defaults applied.
func (o Options) TurnablePlatforms() []TurnablePlatformSpec {
	out := slices.Clone(o.TPlatforms)
	if len(out) == 0 {
		out = []TurnablePlatformSpec{{ID: TurnableVKTeams, Platform: TurnableVKTeams}}
	}
	for i := range out {
		if out[i].Peers == 0 {
			out[i].Peers = TurnablePeers
		}
	}
	return out
}

// MigrateTurnable moves an older flat destination into the route list, so what gets stored has one shape.
func (o Options) MigrateTurnable() Options {
	o.TRoutes = o.TurnableRoutes()
	o.TTarget, o.TSocket = "", ""
	return o
}

// TurnableDefaults fills the options that have a default.
func (o Options) TurnableDefaults() Options {
	o = o.MigrateTurnable()
	o.TPlatforms = o.TurnablePlatforms()
	if o.TCloak == "" {
		o.TCloak = TurnableCloak
	}
	return o
}

// validateTurnable checks the Turnable fields of an inbound.
func (o Options) validateTurnable() error {
	if err := o.validateTurnablePlatforms(); err != nil {
		return err
	}
	if err := o.validateTurnableRoutes(); err != nil {
		return err
	}
	switch o.TCloak {
	case "", "none", "mask", "srtp":
	default:
		return Invalid("options.t_cloak", "unknown cloak %q", o.TCloak)
	}
	if g := o.TGateway; g != "" {
		host, port, err := net.SplitHostPort(g)
		if err != nil {
			host = g
		} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return Invalid("options.t_gateway", "the port %q is not valid", port)
		}
		if strings.ContainsAny(host, "/ ") || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
			return Invalid("options.t_gateway", "give an address or address:port")
		}
	}
	if o.TGrace != "" {
		if d, err := time.ParseDuration(o.TGrace); err != nil || d <= 0 {
			return Invalid("options.t_grace", "use a duration like 30s or 2m")
		}
	}
	if o.TRetries < -1 {
		return Invalid("options.t_retries", "use -1 to retry forever, or a count of 0 or more")
	}
	pub, err := base64.StdEncoding.DecodeString(o.TPublic)
	if err != nil {
		return Invalid("options.t_public", "the public key is not base64")
	}
	if _, err := mlkem.NewEncapsulationKey768(pub); err != nil {
		return Invalid("options.t_public", "the public key is not an ML-KEM-768 key")
	}
	priv, err := base64.StdEncoding.DecodeString(o.TPrivate)
	if err != nil {
		return Invalid("options.t_private", "the private key is not base64")
	}
	if _, err := mlkem.NewDecapsulationKey768(priv); err != nil {
		return Invalid("options.t_private", "the private key is not an ML-KEM-768 key")
	}
	return nil
}

// validateTurnablePlatforms checks every platform, naming the field of the first one that is wrong.
func (o Options) validateTurnablePlatforms() error {
	seen := map[string]bool{}
	data := false
	for i, p := range o.TurnablePlatforms() {
		at := func(f string) string { return "options.t_platforms." + strconv.Itoa(i) + "." + f }
		if !turnableID.MatchString(p.ID) {
			return Invalid(at("id"), "use lowercase letters, digits, - and _ for the id, up to 32 characters")
		}
		if seen[p.ID] {
			return Invalid(at("id"), "another platform already uses the id %q", p.ID)
		}
		seen[p.ID] = true
		if p.Platform != TurnableVK && p.Platform != TurnableVKTeams {
			return Invalid(at("platform"), "unknown platform %q", p.Platform)
		}
		if err := CheckPlaceholders(p.Name, PlatformNamePlaceholders); err != nil {
			return Invalid(at("name"), "%s", err)
		}
		if p.Peers < 0 || p.Peers > 255 {
			return Invalid(at("peers"), "use from 1 to 255 peer connections")
		}
		data = data || !p.SignalingOnly
	}
	if !data {
		return Invalid("options.t_platforms", "at least one platform must carry data")
	}
	return nil
}

// validateTurnableRoutes checks every destination, naming the field of the first one that is wrong.
func (o Options) validateTurnableRoutes() error {
	routes := o.TurnableRoutes()
	if len(routes) == 0 {
		return Invalid("options.t_routes", "add at least one destination")
	}
	if len(routes) > TurnableMaxRoutes {
		return Invalid("options.t_routes", "a server takes up to %d destinations", TurnableMaxRoutes)
	}
	seen := map[string]bool{}
	ports := map[int]bool{}
	for i, r := range routes {
		at := func(f string) string { return "options.t_routes." + strconv.Itoa(i) + "." + f }
		if !turnableID.MatchString(r.ID) {
			return Invalid(at("id"), "use lowercase letters, digits, - and _ for the id, up to 32 characters")
		}
		if seen[r.ID] {
			return Invalid(at("id"), "another destination already uses the id %q", r.ID)
		}
		seen[r.ID] = true
		if err := CheckPlaceholders(r.Name, RouteNamePlaceholders); err != nil {
			return Invalid(at("name"), "%s", err)
		}
		if err := CheckPlaceholders(r.VpnRemark, RouteNamePlaceholders); err != nil {
			return Invalid(at("vpn_remark"), "%s", err)
		}
		if _, _, err := r.Split(); err != nil {
			return Invalid(at("target"), "%s", err)
		}
		if r.Socket != "tcp" && r.Socket != "udp" {
			return Invalid(at("socket"), "pick tcp or udp for the destination socket")
		}
		if c := r.Combine; c != nil {
			switch c.Strategy {
			case "", CombineConcat, CombineFirst:
			case CombineForce:
				if strings.TrimSpace(c.Override) == "" {
					return Invalid(at("combine.override"), "write the name to use")
				}
			default:
				return Invalid(at("combine.strategy"), "unknown strategy %q", c.Strategy)
			}
			if err := CheckPlaceholders(c.Override, RouteNamePlaceholders); err != nil {
				return Invalid(at("combine.override"), "%s", err)
			}
		}
		if err := r.validateKind(at); err != nil {
			return err
		}
		if r.LocalPort < 0 || r.LocalPort > 65535 {
			return Invalid(at("local_port"), "use a port from 1 to 65535")
		}
		if r.LocalPort != 0 {
			if ports[r.LocalPort] {
				return Invalid(at("local_port"), "another destination already uses the port %d", r.LocalPort)
			}
			ports[r.LocalPort] = true
		}
	}
	return nil
}

// validateKind checks what a route offers to apps other than Turnable.
func (r TurnableRouteSpec) validateKind(at func(string) string) error {
	switch r.Kind {
	case "", RouteExternal:
		return nil
	case RouteInbound:
		if r.InboundID <= 0 {
			return Invalid(at("inbound_id"), "pick the inbound this destination leads to")
		}
	case RouteCustom:
		if strings.TrimSpace(r.URL) == "" {
			return Invalid(at("url"), "write the link other apps should get")
		}
		if !strings.Contains(r.URL, "://") {
			return Invalid(at("url"), "a link starts with a scheme, like vless://")
		}
		if err := CheckPlaceholders(r.URL, RouteURLVars); err != nil {
			return Invalid(at("url"), "%s", err)
		}
	default:
		return Invalid(at("kind"), "unknown kind %q", r.Kind)
	}
	if r.LocalPort == 0 {
		return Invalid(at("local_port"), "pick the port the Turnable app listens on, from 1 to 65535")
	}
	return nil
}
