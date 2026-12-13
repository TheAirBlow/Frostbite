package compose

import (
	"net"
	"slices"
	"strconv"

	"frostbite/internal/db"
	"frostbite/internal/share"
	"frostbite/internal/spec"
)

// Profile is one connection a user can import: an upstream plus where it came from.
type Profile struct {
	spec.Upstream
	NodeID    int64  `json:"node_id"`
	NodeName  string `json:"node_name"`
	InboundID int64  `json:"inbound_id"`
	HostID    int64  `json:"host_id"`
	Country   string `json:"country"`
	Bridge    bool   `json:"bridge"`
	// Via says the profile only works together with a Turnable app: "turnable" is the tunnel itself, "turnable-local"
	// a connection to the port the Turnable app listens on.
	Via string `json:"via,omitempty"`
}

// ProfileMode says which kind of app the profiles are for.
type ProfileMode int

const (
	// ModeAll lists everything, for pages a person reads.
	ModeAll ProfileMode = iota
	// ModeStandard is for ordinary VPN apps. Turnable tunnels are replaced by connections to the local port of the
	// Turnable app, for the destinations that offer one.
	ModeStandard
	// ModeTurnable is for Turnable apps, which only understand their own links.
	ModeTurnable
)

// Profiles lists every connection a user may use, given the squads they are in.
func (t *Topology) Profiles(u db.User, squadIDs []int64, mode ProfileMode) []Profile {
	allowed := t.allowedInbounds(squadIDs)

	var ids []int64
	for id := range allowed {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b int64) int {
		ia, ib := t.Inbounds[a], t.Inbounds[b]
		na, nb := t.Nodes[t.Daemons[ia.DaemonID].NodeID], t.Nodes[t.Daemons[ib.DaemonID].NodeID]
		switch {
		case na.Sort != nb.Sort:
			return int(na.Sort - nb.Sort)
		case na.ID != nb.ID:
			return int(na.ID - nb.ID)
		case ia.Sort != ib.Sort:
			return int(ia.Sort - ib.Sort)
		}
		return int(a - b)
	})

	var out []Profile
	for _, id := range ids {
		in, ok := t.Inbounds[id]
		if !ok || !in.Enabled || in.Hidden || in.Protocol == spec.ProtoForward {
			continue
		}
		d := t.Daemons[in.DaemonID]
		node := t.Nodes[d.NodeID]
		if !d.Enabled || !node.Enabled {
			continue
		}

		if in.Protocol == spec.ProtoTurnable {
			out = append(out, t.tunnelProfiles(in, u, squadIDs, mode)...)
			continue
		}
		if mode == ModeTurnable {
			continue
		}
		si := specInbound(in)
		// a loopback inbound is only reachable through a host that names the proxy in front of it
		if si.IsLoopback() && !slices.ContainsFunc(t.Hosts[id], func(h db.Host) bool { return h.Enabled && h.Address != "" }) {
			continue
		}
		user := UserFor(si, u)
		hosts := t.Hosts[id]
		if len(hosts) == 0 {
			hosts = []db.Host{{ID: 0, InboundID: id, Remark: share.DefaultRemark, Enabled: true}}
		}
		for _, h := range hosts {
			if !h.Enabled || (si.IsLoopback() && h.Address == "") {
				continue
			}
			ep := share.Endpoint{Inbound: si, Host: HostOf(h), NodeAddress: node.Address, NodeName: node.Name, Country: node.Country, Username: u.Username}
			up, err := share.Upstream(ep, user)
			if err != nil {
				continue
			}
			if in.Protocol == spec.ProtoShadowTLS {
				inner, ok := t.detourOf(in, u, ep)
				if !ok {
					continue
				}
				up.Inner = &inner
			}
			p := Profile{
				Upstream: up, NodeID: node.ID, NodeName: node.Name, InboundID: id, HostID: h.ID, Country: node.Country,
				Bridge: h.BridgeInboundID != nil,
			}
			out = append(out, p)
		}
	}
	return out
}

// detourOf describes the inbound a shadowtls inbound forwards to, as the client sees it.
func (t *Topology) detourOf(in db.Inbound, u db.User, outer share.Endpoint) (spec.Upstream, bool) {
	for _, o := range t.Inbounds {
		if o.DaemonID != in.DaemonID || o.Tag != in.Options.STLSDetour {
			continue
		}
		si := specInbound(o)
		ep := share.Endpoint{Inbound: si, Host: outer.Host, NodeAddress: outer.NodeAddress, NodeName: outer.NodeName, Country: outer.Country, Username: outer.Username}
		ep.Host.Port, ep.Host.Path, ep.Host.Host = outer.Host.Port, "", ""
		inner, err := share.Upstream(ep, UserFor(si, u))
		if err != nil {
			return spec.Upstream{}, false
		}
		return inner, true
	}
	return spec.Upstream{}, false
}

// InboundTarget is where a Turnable server reaches one of the panel's inbounds: on the same node it dials loopback
// on the host's published port (e.g. 127.0.0.1:443 when a local proxy fronts a loopback inbound, else the inbound's
// listen address and port); on another node it dials the host's published address and port.
func InboundTarget(sameNode bool, in db.Inbound, hosts []db.Host, node db.Node) string {
	ep := share.Endpoint{Inbound: specInbound(in), Host: hostFor(hosts), NodeAddress: node.Address, NodeName: node.Name}
	addr, port := ep.Address()
	if !sameNode {
		return net.JoinHostPort(addr, strconv.Itoa(port))
	}
	host := in.Listen
	if host == "" || host == "0.0.0.0" || host == "::" || port != int(in.Port) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// ResolveRoutes points the Turnable destinations that lead to one of the panel's inbounds at that inbound's current
// address, so changing its port, host or node address does not leave a tunnel dangling.
func (t *Topology) ResolveRoutes(nodeID int64, o spec.Options) spec.Options {
	if len(o.TRoutes) == 0 {
		return o
	}
	routes := slices.Clone(o.TRoutes)
	for i, r := range routes {
		if r.Kind != spec.RouteInbound {
			continue
		}
		target, ok := t.Inbounds[r.InboundID]
		if !ok {
			continue
		}
		targetNodeID := t.Daemons[target.DaemonID].NodeID
		routes[i].Target = InboundTarget(targetNodeID == nodeID, target, t.Hosts[target.ID], t.Nodes[targetNodeID])
	}
	o.TRoutes = routes
	return o
}

// localProfiles are the connections ordinary apps get for the destinations of a Turnable inbound: ones that point at
// the port the Turnable app listens on, in whatever form the thing behind the tunnel needs.
func (t *Topology) localProfiles(in db.Inbound, si spec.Inbound, node db.Node, u db.User, user spec.User, allowed map[int64]bool) []Profile {
	ep := t.tunnelEndpoint(in, u)
	several := len(user.Tunnel.Routes) > 1 || si.Options.TSplit
	var out []Profile
	for _, r := range si.Options.TurnableRoutes() {
		if _, granted := user.Tunnel.Routes[r.ID]; !granted || !r.IsLocal() {
			continue
		}
		vars := t.routePlaceholders(ep, user, r)
		r.Name = routeName(vars, r, several, in.Tag)
		var (
			up spec.Upstream
			ok bool
		)
		switch r.Kind {
		case spec.RouteInbound:
			up, ok = t.localInbound(r, u, allowed)
		case spec.RouteCustom:
			up, ok = localCustom(r, vars, user)
		}
		if ok {
			out = append(out, Profile{Upstream: up, NodeID: node.ID, NodeName: node.Name, InboundID: in.ID, Country: node.Country, Via: "turnable-local"})
		}
	}
	return out
}

// localInbound describes one of the panel's inbounds as seen through a Turnable tunnel: same credentials and
// settings, but the address is the port of the Turnable app on the device.
func (t *Topology) localInbound(r spec.TurnableRouteSpec, u db.User, allowed map[int64]bool) (spec.Upstream, bool) {
	target, ok := t.Inbounds[r.InboundID]
	// a user without access to the inbound has no credentials on it
	if !ok || !target.Enabled || !allowed[target.ID] || target.Protocol == spec.ProtoForward || target.Protocol == spec.ProtoTurnable || target.Protocol == spec.ProtoShadowTLS {
		return spec.Upstream{}, false
	}
	targetNode := t.Nodes[t.Daemons[target.DaemonID].NodeID]
	tsi := specInbound(target)
	host := hostFor(t.Hosts[target.ID])
	origAddr := host.Address
	host.Address, host.Port = "127.0.0.1", r.LocalPort

	// The app talks to localhost, but the server still has to be addressed by its own name.
	name := firstNonEmpty(host.SNI, tsi.Security.SNI, acmeDomain(tsi.Security))
	if name == "" && origAddr != "" && net.ParseIP(origAddr) == nil {
		name = origAddr
	}
	if name == "" && net.ParseIP(targetNode.Address) == nil {
		name = targetNode.Address
	}
	if host.SNI == "" && tsi.Security.Type == spec.SecurityTLS {
		host.SNI = name
	}
	switch tsi.Transport.Type {
	case spec.TransportWS, spec.TransportHTTPUpgrade, spec.TransportXHTTP:
		if host.Host == "" && tsi.Transport.Host == "" {
			host.Host = name
		}
	}

	up, err := share.Upstream(share.Endpoint{Inbound: tsi, Host: host, NodeAddress: "127.0.0.1", NodeName: targetNode.Name, Country: targetNode.Country, Username: u.Username}, UserFor(tsi, u))
	up.Name = r.Name
	return up, err == nil
}

// localCustom renders a link written by hand for a destination.
func localCustom(r spec.TurnableRouteSpec, vars spec.Placeholders, cred spec.User) (spec.Upstream, bool) {
	vars["host"], vars["port"] = "127.0.0.1", strconv.Itoa(r.LocalPort)
	vars["uuid"], vars["password"], vars["name"] = cred.UUID, cred.Password, r.Name
	link := vars.ExpandURL(r.URL)
	// A link the panel understands can be drawn in every format. Any other is handed over as it is.
	up, err := share.ParseLink(link)
	if err != nil {
		up = spec.Upstream{Protocol: "custom", Address: "127.0.0.1", Port: r.LocalPort}
	}
	up.RawLink, up.Name = link, r.Name
	return up, true
}

// routePlaceholders are the values the name and link of a destination can refer to. Plain names describe the Turnable
// inbound; names with @ describe the inbound the destination leads to. See spec.RouteNamePlaceholders.
func (t *Topology) routePlaceholders(ep share.Endpoint, user spec.User, r spec.TurnableRouteSpec) spec.Placeholders {
	p := share.Placeholders(ep, user)
	p["remark"] = share.Remark(ep, user)
	// inbound_remark is deprecated, {@remark} replaces it
	p["inbound_remark"] = p["remark"]
	if target, ok := t.Inbounds[r.InboundID]; ok && r.Kind == spec.RouteInbound {
		tep := ep
		tep.Inbound, tep.Host = specInbound(target), hostFor(t.Hosts[target.ID])
		node := t.Nodes[t.Daemons[target.DaemonID].NodeID]
		tep.NodeAddress, tep.NodeName, tep.Country = node.Address, node.Name, node.Country
		for k, v := range share.Placeholders(tep, user) {
			p["@"+k] = v
		}
		p["@remark"] = share.Remark(tep, user)
		p["inbound_remark"] = p["@remark"]
	}
	p["route"] = r.ID
	return p
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func acmeDomain(s spec.Security) string {
	if s.ACME != nil {
		return s.ACME.Domain
	}
	return ""
}
