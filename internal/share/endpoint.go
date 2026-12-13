// Package share turns inbounds into client profiles, share links and subscription documents.
package share

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"frostbite/internal/spec"
)

// Host is how an inbound is presented to clients, overriding the server side values.
type Host struct {
	Remark      string
	Address     string
	Port        int
	SNI         string
	Host        string
	Path        string
	ALPN        []string
	Fingerprint string
	Insecure    bool
	Security    string // what clients connect with when a proxy in front differs from the inbound: tls or none
	Mux         *spec.Mux
	Fragment    *spec.Frag
}

// Endpoint is one reachable way into an inbound.
type Endpoint struct {
	Inbound     spec.Inbound
	Host        Host
	NodeAddress string
	NodeName    string
	Country     string
	Username    string // what {user} shows; empty uses the user's label
}

// Upstream builds the client side description of an endpoint for one user.
func Upstream(ep Endpoint, u spec.User) (spec.Upstream, error) {
	in, h := ep.Inbound, ep.Host
	addr, port := ep.Address()
	if addr == "" {
		return spec.Upstream{}, fmt.Errorf("inbound %s has no address to advertise", in.Tag)
	}

	up := spec.Upstream{
		Name:      Remark(ep, u),
		Protocol:  in.Protocol,
		Address:   addr,
		Port:      port,
		UUID:      u.UUID,
		Password:  u.Password,
		Transport: in.Transport,
		Security:  clientSecurity(in.Security, h),
		Options:   in.Options,
	}
	switch in.Protocol {
	case spec.ProtoNaive:
		up.Username = u.Name
	case spec.ProtoSOCKS, spec.ProtoHTTP, spec.ProtoMixed:
		// an open proxy must not be sent anyone's password
		if in.Options.Auth {
			up.Username = u.Name
		} else {
			up.Password = ""
		}
	case spec.ProtoShadowsocks:
		// a 2022 client proves both the server's key and its own
		if strings.HasPrefix(in.Options.Method, "2022-") && in.Options.ServerKey != "" {
			up.Password = in.Options.ServerKey + ":" + u.Password
		}
	}
	if in.Protocol == spec.ProtoVLESS {
		up.Options.Flow = cmp.Or(up.Options.Flow, u.Flow)
		if !spec.FlowApplies(in.Transport, in.Security, in.Options) {
			up.Options.Flow = ""
		}
	}

	if h.Path != "" {
		up.Transport.Path = h.Path
	}
	if h.Host != "" {
		up.Transport.Host = h.Host
	}
	if h.Mux != nil {
		up.Options.Mux = h.Mux
	}
	if h.Fragment != nil {
		up.Options.Fragment = h.Fragment
	}
	// the inbound speaks for the server, the client sends what the server receives
	if in.Protocol == spec.ProtoHysteria2 {
		up.Options.UpMbps, up.Options.DownMbps = in.Options.DownMbps, in.Options.UpMbps
	}
	if in.Protocol == spec.ProtoWireGuard {
		addr, err := spec.WGAddress(in.Options.WGSubnet, u.ID)
		if err != nil {
			return spec.Upstream{}, err
		}
		up.Options.WGAddress = addr
	}
	// Server secrets must never reach a client.
	up.Options.ServerKey = ""
	up.Options.Decryption = ""
	up.Options.Fallbacks = nil
	up.Transport.Sockopt = nil
	up.Options.WGPrivate = ""
	up.Options.TPrivate = ""
	return up, nil
}

// clientSecurity strips server only material and applies host overrides.
func clientSecurity(s spec.Security, h Host) spec.Security {
	out := spec.Security{
		Type: s.Type, SNI: s.SNI, ALPN: s.ALPN, Fingerprint: s.Fingerprint, Insecure: s.Insecure, ECHConfig: s.ECHConfig,
		PinnedCert: s.PinnedCert, VerifyName: s.VerifyName,
	}
	if h.Security != "" {
		// the proxy in front terminates TLS, so none of the inbound's own certificate settings apply
		if h.Security != s.Type {
			out = spec.Security{Type: h.Security, Fingerprint: s.Fingerprint, ALPN: s.ALPN}
		}
	}
	if s.Reality != nil && out.Type == spec.SecurityReality {
		out.Reality = &spec.Reality{
			ServerNames: s.Reality.ServerNames, PublicKey: s.Reality.PublicKey, ShortIDs: s.Reality.ShortIDs, SpiderX: s.Reality.SpiderX,
			Mldsa65Verify: s.Reality.Mldsa65Verify,
		}
	}
	if h.SNI != "" {
		if out.Type == spec.SecurityReality && out.Reality != nil {
			out.Reality.ServerNames = []string{h.SNI}
		} else {
			out.SNI = h.SNI
		}
	}
	if len(h.ALPN) > 0 {
		out.ALPN = slices.Clone(h.ALPN)
	}
	if h.Fingerprint != "" {
		out.Fingerprint = h.Fingerprint
	}
	if h.Insecure {
		out.Insecure = true
	}
	if out.Type == spec.SecurityTLS && out.SNI == "" {
		out.SNI = hostOrAddr(h)
	}
	return out
}

// hostOrAddr picks the best name to present as SNI when none is set.
func hostOrAddr(h Host) string {
	if h.Host != "" {
		return h.Host
	}
	return h.Address
}

// Address is where clients connect: the host's override, else the node and inbound.
func (ep Endpoint) Address() (string, int) {
	addr, port := ep.Host.Address, ep.Host.Port
	if addr == "" {
		addr = ep.NodeAddress
	}
	// an inbound only a local proxy can reach is published on the proxy's port
	if port == 0 && ep.Inbound.IsLoopback() && ep.Host.Security == spec.SecurityTLS {
		port = 443
	}
	if port == 0 {
		port = ep.Inbound.Port
	}
	return addr, port
}

// Placeholders are the values a remark of the endpoint can refer to, for one user. See spec.RemarkPlaceholders.
func Placeholders(ep Endpoint, u spec.User) spec.Placeholders {
	sec := cmp.Or(ep.Host.Security, ep.Inbound.Security.Type)
	if sec == "" {
		sec = "none"
	}
	addr, port := ep.Address()
	user := ep.Username
	if user == "" {
		user = u.Name
	}
	return spec.Placeholders{
		"node":      ep.NodeName,
		"country":   ep.Country,
		"inbound":   ep.Inbound.Tag,
		"protocol":  ep.Inbound.Protocol,
		"transport": ep.Inbound.Transport.Type,
		"security":  sec,
		"user":      user,
		"host":      addr,
		"port":      strconv.Itoa(port),
	}
}

// Remark renders a host's remark template for one user.
func Remark(ep Endpoint, u spec.User) string {
	t := ep.Host.Remark
	if t == "" {
		t = DefaultRemark
	}
	return Placeholders(ep, u).Expand(t)
}

// DefaultRemark is the remark of a host that has none.
const DefaultRemark = "{node} {protocol}"

// TunnelRemark is the default remark of a Turnable inbound, whose name has to tell servers on one node apart.
const TunnelRemark = "{node} {inbound}"
