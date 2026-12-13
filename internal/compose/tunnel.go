package compose

import (
	"net"
	"slices"
	"strconv"

	"frostbite/internal/db"
	"frostbite/internal/share"
	"frostbite/internal/spec"
	"frostbite/internal/tunnel"
)

// tunnelHost is the host a Turnable inbound is presented through: its first enabled one. A server advertises a
// single gateway, so any further host is unused.
func (t *Topology) tunnelHost(inboundID int64) db.Host {
	h := db.Host{InboundID: inboundID, Enabled: true}
	if i := slices.IndexFunc(t.Hosts[inboundID], func(h db.Host) bool { return h.Enabled }); i >= 0 {
		h = t.Hosts[inboundID][i]
	}
	if h.Remark == "" {
		h.Remark = share.TunnelRemark
	}
	return h
}

// tunnelEndpoint is how one user reaches a Turnable inbound, using the host's VPN app remark.
func (t *Topology) tunnelEndpoint(in db.Inbound, u db.User) share.Endpoint {
	node := t.Nodes[t.Daemons[in.DaemonID].NodeID]
	return share.Endpoint{
		Inbound: specInbound(in), Host: HostOf(t.tunnelHost(in.ID)),
		NodeAddress: node.Address, NodeName: node.Name, Country: node.Country, Username: u.Username,
	}
}

// turnableEndpoint is tunnelEndpoint with the Turnable-specific remark applied when set.
func (t *Topology) turnableEndpoint(in db.Inbound, u db.User) share.Endpoint {
	h := t.tunnelHost(in.ID)
	if h.TurnableRemark != "" {
		h.Remark = h.TurnableRemark
	}
	node := t.Nodes[t.Daemons[in.DaemonID].NodeID]
	return share.Endpoint{
		Inbound: specInbound(in), Host: HostOf(h),
		NodeAddress: node.Address, NodeName: node.Name, Country: node.Country, Username: u.Username,
	}
}

// tunnelInbound is a Turnable inbound with its defaults, destinations and gateway resolved against the topology.
func (t *Topology) tunnelInbound(in db.Inbound) spec.Inbound {
	si := specInbound(in)
	si.Options = t.ResolveRoutes(t.Daemons[in.DaemonID].NodeID, si.Options.TurnableDefaults())

	host, port := t.tunnelEndpoint(in, db.User{}).Address()
	if gw := si.Options.TGateway; gw != "" {
		if h, p, err := net.SplitHostPort(gw); err == nil {
			si.Options.TGateway = net.JoinHostPort(h, p)
			return si
		}
		host, port = gw, si.Port
	}
	si.Options.TGateway = net.JoinHostPort(host, strconv.Itoa(port))
	return si
}

// allowedInbounds is the set of inbounds a user in the given squads may use.
func (t *Topology) allowedInbounds(squadIDs []int64) map[int64]bool {
	allowed := map[int64]bool{}
	for _, sq := range squadIDs {
		for _, id := range t.SquadInbounds[sq] {
			allowed[id] = true
		}
	}
	return allowed
}

// inSquads reports whether a restriction to some squads lets a user through. No restriction lets everyone through.
func inSquads(restricted, userSquads []int64) bool {
	return len(restricted) == 0 || slices.ContainsFunc(restricted, func(id int64) bool { return slices.Contains(userSquads, id) })
}

// routeName renders a Turnable destination's display name from its placeholders.
func routeName(vars spec.Placeholders, r spec.TurnableRouteSpec, several bool, fallback string) string {
	tpl := r.Name
	if tpl == "" {
		tpl = "{remark}"
		if several {
			tpl = "{remark} {route}"
		}
	}
	return firstNonEmpty(vars.Expand(tpl), fallback)
}

// grant works out what a user may use on a Turnable inbound and what their apps call it, nil when that is nothing.
func (t *Topology) grant(in db.Inbound, si spec.Inbound, u db.User, squadIDs []int64) *spec.TunnelGrant {
	allowed := t.allowedInbounds(squadIDs)
	if !allowed[in.ID] {
		return nil
	}
	ep := t.turnableEndpoint(in, u)
	user := UserFor(si, u)

	var routes []spec.TurnableRouteSpec
	for _, r := range si.Options.TurnableRoutes() {
		// a user without access to the inbound behind a destination has no credentials there
		if inSquads(r.Squads, squadIDs) && (r.Kind != spec.RouteInbound || allowed[r.InboundID]) {
			routes = append(routes, r)
		}
	}

	platforms := map[string]string{}
	data := false
	for _, p := range si.Options.TurnablePlatforms() {
		if !inSquads(p.Squads, squadIDs) {
			continue
		}
		vars := share.Placeholders(ep, user)
		vars["remark"] = share.Remark(ep, user)
		platforms[p.ID] = firstNonEmpty(vars.Expand(p.Name), p.ID)
		data = data || !p.SignalingOnly
	}
	if !data || len(routes) == 0 {
		return nil
	}

	several := len(routes) > 1 || si.Options.TSplit
	combined := slices.ContainsFunc(routes, func(r spec.TurnableRouteSpec) bool { return r.Combine != nil })
	g := &spec.TunnelGrant{Routes: map[string]spec.TunnelName{}, Platforms: platforms}
	for i, r := range routes {
		vars := t.routePlaceholders(ep, user, r)
		name := spec.TunnelName{Name: routeName(vars, r, several, in.Tag)}
		switch c := r.Combine; {
		case c != nil:
			name.Strategy = firstNonEmpty(c.Strategy, spec.CombineConcat)
			name.Delimiter, name.Priority = c.Delimiter, c.Priority
			if name.Strategy == spec.CombineForce {
				name.Override = firstNonEmpty(vars.Expand(c.Override), in.Tag)
			}
		case !combined && i == 0 && len(routes) > 1:
			// one connection carrying everything is named after the inbound rather than every destination
			name.Strategy, name.Override = spec.CombineForce, firstNonEmpty(share.Remark(ep, user), in.Tag)
		}
		g.Routes[r.ID] = name
	}
	return g
}

// tunnelProfiles lists what a user gets for a Turnable inbound.
func (t *Topology) tunnelProfiles(in db.Inbound, u db.User, squadIDs []int64, mode ProfileMode) []Profile {
	hosts := t.Hosts[in.ID]
	if len(hosts) > 0 && !slices.ContainsFunc(hosts, func(h db.Host) bool { return h.Enabled }) {
		return nil
	}
	// a loopback inbound is only reachable where something names the proxy in front of it
	if specInbound(in).IsLoopback() && in.Options.TGateway == "" && t.tunnelHost(in.ID).Address == "" {
		return nil
	}

	si := t.tunnelInbound(in)
	user := UserFor(si, u)
	if user.Tunnel = t.grant(in, si, u, squadIDs); user.Tunnel == nil {
		return nil
	}
	node := t.Nodes[t.Daemons[in.DaemonID].NodeID]

	var out []Profile
	if mode != ModeTurnable {
		out = t.localProfiles(in, si, node, u, user, t.allowedInbounds(squadIDs))
	}
	if mode == ModeStandard {
		return out
	}

	links := [][]string{nil}
	if si.Options.TSplit {
		links = nil
		for _, r := range si.Options.TurnableRoutes() {
			if _, ok := user.Tunnel.Routes[r.ID]; ok {
				links = append(links, []string{r.ID})
			}
		}
	}
	gateway, portText, _ := net.SplitHostPort(si.Options.TGateway)
	port, _ := strconv.Atoi(portText)
	host := t.tunnelHost(in.ID)
	for _, routes := range links {
		link, name, err := tunnel.ClientLink(si, user, routes...)
		if err != nil {
			continue
		}
		out = append(out, Profile{
			Upstream: spec.Upstream{Name: name, Protocol: in.Protocol, Address: gateway, Port: port, RawLink: link},
			NodeID:   node.ID, NodeName: node.Name, InboundID: in.ID, HostID: host.ID, Country: node.Country,
			Bridge: host.BridgeInboundID != nil, Via: "turnable",
		})
	}
	return out
}
