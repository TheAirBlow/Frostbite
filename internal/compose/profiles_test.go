package compose

import (
	"strings"
	"testing"

	tconfig "github.com/theairblow/turnable/pkg/config"

	"frostbite/internal/db"
	"frostbite/internal/keys"
	"frostbite/internal/spec"
	"frostbite/internal/tunnel"
)

// turnableTopology is one node with an xray daemon, a Turnable daemon, and a Turnable inbound whose destinations
// show each kind: one of the panel's inbounds, a plain external destination, and a link written by hand.
func turnableTopology(t *testing.T) (*Topology, db.User) {
	t.Helper()
	pair, err := keys.Turnable()
	if err != nil {
		t.Fatal(err)
	}
	reality := spec.Security{Type: spec.SecurityReality, Reality: &spec.Reality{
		Dest: "www.example.com:443", ServerNames: []string{"www.example.com"}, PrivateKey: "priv", PublicKey: "pub", ShortIDs: []string{"ab"},
	}}
	topo := &Topology{
		Nodes:   map[int64]db.Node{1: {ID: 1, Name: "Frankfurt", Address: "vpn.example.com", Country: "DE", Enabled: true}},
		Daemons: map[int64]db.Daemon{10: {ID: 10, NodeID: 1, Kind: "xray", Enabled: true}, 11: {ID: 11, NodeID: 1, Kind: "turnable", Enabled: true}},
		Inbounds: map[int64]db.Inbound{
			// only reachable through the tunnel
			100: {ID: 100, DaemonID: 10, Tag: "vless-inner", Protocol: spec.ProtoVLESS, Listen: "127.0.0.1", Port: 8443, Transport: spec.Transport{Type: "tcp"}, Security: reality, Enabled: true},
			101: {ID: 101, DaemonID: 11, Tag: "turn", Protocol: spec.ProtoTurnable, Listen: "0.0.0.0", Port: 56000, Enabled: true, Options: spec.Options{
				TPrivate: pair.Private, TPublic: pair.Public,
				TRoutes: []spec.TurnableRouteSpec{
					{ID: "vpn", Name: "Via tunnel", Kind: spec.RouteInbound, InboundID: 100, Socket: "tcp", LocalPort: 10800},
					{ID: "wg", Target: "127.0.0.1:51820", Socket: "udp"},
					{ID: "hand", Kind: spec.RouteCustom, Target: "127.0.0.1:1080", Socket: "tcp", URL: "socks://{user}:{password}@{host}:{port}#{name}", LocalPort: 10801},
				},
			}},
			102: {ID: 102, DaemonID: 10, Tag: "vless-public", Protocol: spec.ProtoVLESS, Listen: "", Port: 443, Transport: spec.Transport{Type: "tcp"}, Security: reality, Enabled: true},
		},
		Hosts:         map[int64][]db.Host{},
		SquadInbounds: map[int64][]int64{1: {100, 101, 102}, 2: {101, 102}},
	}
	return topo, db.User{ID: 5, Username: "alice", Uuid: "11111111-1111-4111-8111-111111111111", Password: "secret"}
}

func TestOrdinaryAppsGetConnectionsToTheLocalPort(t *testing.T) {
	topo, u := turnableTopology(t)
	got := topo.Profiles(u, []int64{1}, ModeStandard)

	var local []Profile
	for _, p := range got {
		if p.Protocol == spec.ProtoTurnable {
			t.Fatal("an ordinary app must not be handed a turnable:// link")
		}
		if p.Via == "turnable-local" {
			local = append(local, p)
		}
	}
	if len(got) != 3 || len(local) != 2 {
		t.Fatalf("want the public inbound plus two local connections, got %d profiles (%d local)", len(got), len(local))
	}

	vpn := local[0]
	if vpn.Protocol != spec.ProtoVLESS || vpn.Address != "127.0.0.1" || vpn.Port != 10800 || vpn.Name != "Frankfurt turn vpn" {
		t.Fatalf("the inbound route should look like its inbound at the local port: %+v", vpn.Upstream)
	}
	if vpn.Security.Type != spec.SecurityReality || vpn.Security.Reality == nil || vpn.Security.Reality.ServerNames[0] != "www.example.com" {
		t.Fatalf("the settings of the inbound must carry over: %+v", vpn.Security)
	}
	if vpn.UUID == "" {
		t.Fatal("the user needs their credentials on that inbound")
	}

	hand := local[1]
	if hand.Protocol != spec.ProtoSOCKS || hand.Address != "127.0.0.1" || hand.Port != 10801 {
		t.Fatalf("the custom link should be read back into an upstream: %+v", hand.Upstream)
	}
	if !strings.HasPrefix(hand.RawLink, "socks://alice:") || !strings.Contains(hand.RawLink, "@127.0.0.1:10801#") {
		t.Fatalf("placeholders were not filled in: %q", hand.RawLink)
	}
	if hand.Name != "Frankfurt turn hand" {
		t.Fatalf("a destination without a name takes the tunnel's remark and its id, got %q", hand.Name)
	}
}

func TestRouteNamesFillPlaceholders(t *testing.T) {
	topo, u := turnableTopology(t)
	in := topo.Inbounds[101]
	in.Options.TRoutes[0].Name = "{flag} {country_name:ru} {route} {user}"
	in.Options.TRoutes[0].VpnRemark = "{flag} {country_name:ru} {route} {user} VPN"
	topo.Inbounds[101] = in

	cfg := clientConfig(t, topo.Profiles(u, []int64{1}, ModeTurnable)[0])
	if cfg.Routes["vpn"].Name != "🇩🇪 Германия vpn alice" {
		t.Fatalf("turnable route name got %q", cfg.Routes["vpn"].Name)
	}

	for _, p := range topo.Profiles(u, []int64{1}, ModeStandard) {
		if p.Via == "turnable-local" && p.Port == 10800 {
			if p.Name != "🇩🇪 Германия vpn alice VPN" {
				t.Fatalf("vpn route remark got %q", p.Name)
			}
			return
		}
	}
	t.Fatal("no local connection for the inbound route")
}

func TestAtPlaceholdersComeFromTheTargetInbound(t *testing.T) {
	topo, u := turnableTopology(t)
	topo.Hosts[100] = []db.Host{{ID: 7, InboundID: 100, Remark: "{flag} Reality", Enabled: true}}
	in := topo.Inbounds[101]
	in.Options.TRoutes[0].Name = "{@inbound} {@remark} {@protocol} {@node} {@country} {@flag} {@host}:{@port}"
	in.Options.TRoutes[1].Name = "{@remark}"
	topo.Inbounds[101] = in

	cfg := clientConfig(t, topo.Profiles(u, []int64{1}, ModeTurnable)[0])
	if want := "vless-inner 🇩🇪 Reality vless Frankfurt DE 🇩🇪 vpn.example.com:8443"; cfg.Routes["vpn"].Name != want {
		t.Fatalf("got %q, want %q", cfg.Routes["vpn"].Name, want)
	}
	// a destination that is not an inbound falls back to the tunnel's remark
	if cfg.Routes["wg"].Name != "Frankfurt turn" {
		t.Fatalf("got %q", cfg.Routes["wg"].Name)
	}
}

// clientConfig reads a profile's link back with Turnable's own parser.
func clientConfig(t *testing.T, p Profile) *tconfig.ClientConfig {
	t.Helper()
	cfg, err := tconfig.ParseClientConfig([]byte(p.RawLink))
	if err != nil {
		t.Fatalf("turnable cannot read our link %q: %v", p.RawLink, err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the link does not validate: %v", err)
	}
	return cfg
}

// editTunnel changes the options of the Turnable inbound of a test topology.
func editTunnel(topo *Topology, f func(o *spec.Options)) {
	in := topo.Inbounds[101]
	f(&in.Options)
	topo.Inbounds[101] = in
}

func TestTurnableLinkCarriesRouteNamesAndTheGateway(t *testing.T) {
	topo, u := turnableTopology(t)
	got := topo.Profiles(u, []int64{1}, ModeTurnable)
	cfg := clientConfig(t, got[0])
	if cfg.Routes["vpn"].Name != "Via tunnel" || cfg.Routes["wg"].Name != "Frankfurt turn wg" {
		t.Fatalf("got %+v", cfg.Routes)
	}
	if cfg.Name != "Frankfurt turn" || got[0].Name != cfg.Name {
		t.Fatalf("a link with several destinations is named after the inbound, got %q and %q", cfg.Name, got[0].Name)
	}
	srv := cfg.Servers["turn"]
	if srv.Gateway != "vpn.example.com:56000" || srv.Cloak != "srtp" {
		t.Fatalf("server is wrong: %+v", srv)
	}
	if ids := srv.Platforms.IDs(); len(ids) != 1 || ids[0] != spec.TurnableVKTeams {
		t.Fatalf("platforms are wrong: %v", ids)
	}
	if cfg.Routes["vpn"].PortHint != 10800 || cfg.Routes["wg"].PortHint != 0 {
		t.Fatalf("port hints are wrong: %+v", cfg.Routes)
	}
	if strings.Contains(got[0].RawLink, topo.Inbounds[101].Options.TPrivate) || got[0].Options.TPrivate != "" {
		t.Fatal("the server's private key must never reach a client")
	}
}

func TestTurnableGatewayCanBeSet(t *testing.T) {
	topo, u := turnableTopology(t)
	for given, want := range map[string]string{"203.0.113.9": "203.0.113.9:56000", "relay.example.com:443": "relay.example.com:443"} {
		editTunnel(topo, func(o *spec.Options) { o.TGateway = given })
		if got := clientConfig(t, topo.Profiles(u, []int64{1}, ModeTurnable)[0]).Servers["turn"].Gateway; got != want {
			t.Fatalf("%q: got %q", given, got)
		}
	}
}

func TestCombinedNameFollowsTheDestinationsSettings(t *testing.T) {
	topo, u := turnableTopology(t)
	editTunnel(topo, func(o *spec.Options) {
		o.TRoutes[1].Name = "WG"
		o.TRoutes[1].Combine = &spec.TurnableCombine{Delimiter: " + ", Priority: 5}
		o.TRoutes[2].Name = "Hand"
	})
	if got := clientConfig(t, topo.Profiles(u, []int64{1}, ModeTurnable)[0]).Name; got != "WG + Hand + Via tunnel" {
		t.Fatalf("got %q", got)
	}
	editTunnel(topo, func(o *spec.Options) {
		o.TRoutes[1].Combine = &spec.TurnableCombine{Strategy: spec.CombineForce, Override: "All of {user}"}
	})
	if got := clientConfig(t, topo.Profiles(u, []int64{1}, ModeTurnable)[0]).Name; got != "All of alice" {
		t.Fatalf("got %q", got)
	}
}

func TestSplitListsEachDestinationOnItsOwn(t *testing.T) {
	topo, u := turnableTopology(t)
	editTunnel(topo, func(o *spec.Options) { o.TSplit = true })
	got := topo.Profiles(u, []int64{1}, ModeTurnable)
	if len(got) != 3 {
		t.Fatalf("got %d profiles", len(got))
	}
	for i, id := range []string{"vpn", "wg", "hand"} {
		cfg := clientConfig(t, got[i])
		if _, ok := cfg.Routes[id]; !ok || len(cfg.Routes) != 1 {
			t.Fatalf("profile %d should carry only %s: %+v", i, id, cfg.Routes)
		}
	}
	if got[0].Name != "Via tunnel" || got[1].Name != "Frankfurt turn wg" {
		t.Fatalf("names are wrong: %q %q", got[0].Name, got[1].Name)
	}
}

func TestSquadsLimitDestinationsAndPlatforms(t *testing.T) {
	topo, u := turnableTopology(t)
	editTunnel(topo, func(o *spec.Options) {
		o.TPlatforms = []spec.TurnablePlatformSpec{
			{ID: "teams", Platform: spec.TurnableVKTeams},
			{ID: "vk", Platform: spec.TurnableVK, Name: "VK for {user}", Squads: []int64{1}},
		}
		o.TRoutes[1].Squads = []int64{1}
	})

	all := clientConfig(t, topo.Profiles(u, []int64{1}, ModeTurnable)[0])
	if len(all.Routes) != 3 || all.Servers["turn"].Platforms.Len() != 2 {
		t.Fatalf("a squad member gets everything: %+v", all)
	}
	if e, _ := all.Servers["turn"].Platforms.Get("vk"); e.Name != "VK for alice" || e.Peers() != spec.TurnablePeers {
		t.Fatalf("platform is wrong: %+v", e)
	}

	limited := clientConfig(t, topo.Profiles(u, []int64{2}, ModeTurnable)[0])
	if _, ok := limited.Routes["wg"]; ok {
		t.Fatal("a destination of another squad was handed out")
	}
	// squad 2 has no access to the inbound behind "vpn" either
	if len(limited.Routes) != 1 || limited.Servers["turn"].Platforms.Len() != 1 {
		t.Fatalf("got %+v", limited)
	}

	editTunnel(topo, func(o *spec.Options) { o.TPlatforms[0].Squads = []int64{1} })
	if got := topo.Profiles(u, []int64{2}, ModeTurnable); len(got) != 0 {
		t.Fatalf("a user with no platform left gets nothing: %+v", got)
	}
}

func TestTheDaemonGetsTheSameLinkAsTheUser(t *testing.T) {
	topo, u := turnableTopology(t)
	editTunnel(topo, func(o *spec.Options) { o.TRoutes[1].Squads = []int64{1} })
	topo.byDaemon = map[int64][]db.Inbound{11: {topo.Inbounds[101]}}
	other := db.User{ID: 6, Username: "bob", Uuid: "22222222-2222-4222-8222-222222222222", Password: "other"}
	snap := &Snapshot{
		Topology: topo, userByID: map[int64]db.User{u.ID: u, other.ID: other},
		inboundUsers: map[int64][]int64{101: {u.ID, other.ID}}, userSquads: map[int64][]int64{u.ID: {1}, other.ID: {2}},
	}
	d, err := snap.Build(11)
	if err != nil {
		t.Fatal(err)
	}
	in := d.Inbounds[0]
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(in.Users) != 2 || in.Users[0].Tunnel == nil {
		t.Fatalf("users are wrong: %+v", in.Users)
	}
	if _, ok := in.Users[1].Tunnel.Routes["wg"]; ok {
		t.Fatal("the daemon was told to allow a destination the user's squads do not")
	}
	link, _, err := tunnel.ClientLink(in, in.Users[0])
	if err != nil {
		t.Fatal(err)
	}
	if want := topo.Profiles(u, []int64{1}, ModeTurnable)[0].RawLink; link != want {
		t.Fatal("the daemon and the panel disagree about the user's link")
	}
}

func TestTurnableAppsGetOnlyTheTunnel(t *testing.T) {
	topo, u := turnableTopology(t)
	got := topo.Profiles(u, []int64{1}, ModeTurnable)
	if len(got) != 1 || got[0].Protocol != spec.ProtoTurnable || got[0].Via != "turnable" {
		t.Fatalf("got %+v", got)
	}
}

func TestEverythingIsListedForPeople(t *testing.T) {
	topo, u := turnableTopology(t)
	if got := topo.Profiles(u, []int64{1}, ModeAll); len(got) != 4 {
		t.Fatalf("want the public inbound, the tunnel and two local connections, got %d", len(got))
	}
}

func TestNoLocalConnectionWithoutAccessToTheInbound(t *testing.T) {
	topo, u := turnableTopology(t)
	// squad 2 has the tunnel but not the inbound behind it
	for _, p := range topo.Profiles(u, []int64{2}, ModeStandard) {
		if p.Via == "turnable-local" && p.Port == 10800 {
			t.Fatal("a user with no access to the inbound has no credentials for it")
		}
	}
}

func TestRoutesFollowTheInboundTheyLeadTo(t *testing.T) {
	topo, _ := turnableTopology(t)
	in := topo.Inbounds[101]
	moved := topo.Inbounds[100]
	moved.Port = 9999
	topo.Inbounds[100] = moved

	routes := topo.ResolveRoutes(in.Options).TRoutes
	if routes[0].Target != "vpn.example.com:9999" {
		t.Fatalf("the destination should follow the inbound's hostname and port, got %q", routes[0].Target)
	}
	if routes[1].Target != "127.0.0.1:51820" {
		t.Fatalf("other destinations are left alone, got %q", routes[1].Target)
	}
	if in.Options.TRoutes[0].Target != "" {
		t.Fatal("resolving must not change the stored routes")
	}
}

func TestVpnRemarkAppliesToVpnAppsAndPerRouteOverride(t *testing.T) {
	topo, u := turnableTopology(t)
	topo.Hosts[101] = []db.Host{{
		ID: 1, InboundID: 101, Enabled: true,
		Remark:    "{node}",
		VpnRemark: "{node} (Turnable)",
	}}

	turnableProfiles := topo.Profiles(u, []int64{1}, ModeTurnable)
	cfg := clientConfig(t, turnableProfiles[0])
	if cfg.Name != "Frankfurt" {
		t.Fatalf("Turnable link name should use host Remark, got %q", cfg.Name)
	}
	if cfg.Routes["wg"].Name != "Frankfurt wg" {
		t.Fatalf("Turnable route name should use host Remark, got %q", cfg.Routes["wg"].Name)
	}
	if cfg.Routes["vpn"].Name != "Via tunnel" {
		t.Fatalf("Turnable route with Name should use it, got %q", cfg.Routes["vpn"].Name)
	}

	findLocal := func(port int) *Profile {
		for _, p := range topo.Profiles(u, []int64{1}, ModeStandard) {
			if p.Via == "turnable-local" && p.Port == port {
				p := p
				return &p
			}
		}
		return nil
	}

	// Without per-route VpnRemark, VPN apps default to the host's VpnRemark (not the route's Turnable Name).
	if vpn := findLocal(10800); vpn == nil || vpn.Name != "Frankfurt (Turnable) vpn" {
		t.Fatalf("VPN app profile without route VpnRemark should use host VpnRemark, got %+v", vpn)
	}
	if hand := findLocal(10801); hand == nil || hand.Name != "Frankfurt (Turnable) hand" {
		t.Fatalf("VPN app custom profile should use host VpnRemark, got %+v", hand)
	}

	// Per-route VpnRemark overrides the global one for VPN apps while Turnable keeps Name.
	editTunnel(topo, func(o *spec.Options) { o.TRoutes[0].VpnRemark = "{remark} Xray" })
	if vpn := findLocal(10800); vpn == nil || vpn.Name != "Frankfurt (Turnable) Xray" {
		t.Fatalf("per-route VpnRemark should override global VpnRemark, got %+v", vpn)
	}
	if cfg := clientConfig(t, topo.Profiles(u, []int64{1}, ModeTurnable)[0]); cfg.Routes["vpn"].Name != "Via tunnel" {
		t.Fatalf("Turnable route name must stay unaffected by VpnRemark, got %q", cfg.Routes["vpn"].Name)
	}

	// Empty host VpnRemark falls back to host Remark.
	topo.Hosts[101][0].VpnRemark = ""
	if hand := findLocal(10801); hand == nil || hand.Name != "Frankfurt hand" {
		t.Fatalf("empty host VpnRemark should fall back to host Remark, got %+v", hand)
	}
}

func TestCrossNodeInboundRoutePointsToHostnamePort(t *testing.T) {
	topo, u := turnableTopology(t)
	topo.Nodes[2] = db.Node{ID: 2, Name: "Helsinki", Address: "fi.example.com", Country: "FI", Enabled: true}
	topo.Daemons[20] = db.Daemon{ID: 20, NodeID: 2, Kind: "xray", Enabled: true}
	topo.Inbounds[200] = db.Inbound{
		ID: 200, DaemonID: 20, Tag: "vless-fi", Protocol: spec.ProtoVLESS, Listen: "0.0.0.0", Port: 9040,
		Transport: spec.Transport{Type: spec.TransportXHTTP, Path: "/x"},
		Security:  spec.Security{Type: spec.SecurityTLS},
		Enabled:   true,
	}
	topo.SquadInbounds[1] = append(topo.SquadInbounds[1], 200)
	editTunnel(topo, func(o *spec.Options) {
		o.TRoutes = append(o.TRoutes, spec.TurnableRouteSpec{
			ID: "fi", Name: "{@node}", Kind: spec.RouteInbound, InboundID: 200, Socket: "tcp", LocalPort: 10802,
		})
	})

	routes := topo.ResolveRoutes(topo.Inbounds[101].Options).TRoutes
	if routes[0].Target != "vpn.example.com:8443" {
		t.Fatalf("same-node route should use node hostname, got %q", routes[0].Target)
	}
	if routes[3].Target != "fi.example.com:9040" {
		t.Fatalf("cross-node route should use hostname:port, got %q", routes[3].Target)
	}

	// Verify Turnable accepts the hostname:port target when building client links.
	turnableProfiles := topo.Profiles(u, []int64{1}, ModeTurnable)
	if len(turnableProfiles) != 1 {
		t.Fatalf("want 1 turnable profile, got %d", len(turnableProfiles))
	}
	cfg := clientConfig(t, turnableProfiles[0])
	if cfg.Routes["fi"].Name != "Helsinki" {
		t.Fatalf("want route name Helsinki, got %q", cfg.Routes["fi"].Name)
	}

	// Verify local VPN profile uses the remote node's hostname for SNI and Host header.
	var fi *Profile
	for _, p := range topo.Profiles(u, []int64{1}, ModeStandard) {
		if p.Via == "turnable-local" && p.Port == 10802 {
			p := p
			fi = &p
		}
	}
	if fi == nil {
		t.Fatal("missing local profile for cross-node inbound")
	}
	if fi.Security.SNI != "fi.example.com" || fi.Transport.Host != "fi.example.com" {
		t.Fatalf("expected remote node hostname for SNI/Host, got sni=%q host=%q", fi.Security.SNI, fi.Transport.Host)
	}
}

func TestSameNodeInboundRouteUsesHostAddressAndPortWhenFrontedByProxy(t *testing.T) {
	topo, _ := turnableTopology(t)
	port443 := int32(443)
	topo.Hosts[100] = []db.Host{{
		ID: 1, InboundID: 100, Address: "boringdrive.work", Port: &port443, Security: spec.SecurityTLS, Enabled: true,
	}}

	routes := topo.ResolveRoutes(topo.Inbounds[101].Options).TRoutes
	if routes[0].Target != "boringdrive.work:443" {
		t.Fatalf("same-node route fronted by a host on :443 should point to boringdrive.work:443, got %q", routes[0].Target)
	}
}

func TestInboundRouteManualTargetOverrideIsPreserved(t *testing.T) {
	topo, _ := turnableTopology(t)
	editTunnel(topo, func(o *spec.Options) {
		o.TRoutes[0].Target = "127.0.0.1:8443"
		o.TRoutes[0].TargetOverride = true
	})

	routes := topo.ResolveRoutes(topo.Inbounds[101].Options).TRoutes
	if routes[0].Target != "127.0.0.1:8443" {
		t.Fatalf("manual target override should be preserved, got %q", routes[0].Target)
	}

	// Clearing TargetOverride falls back to the inbound's hostname:port even if a stale Target is stored.
	editTunnel(topo, func(o *spec.Options) {
		o.TRoutes[0].TargetOverride = false
	})
	routes = topo.ResolveRoutes(topo.Inbounds[101].Options).TRoutes
	if routes[0].Target != "vpn.example.com:8443" {
		t.Fatalf("non-overridden route should resolve to inbound hostname:port, got %q", routes[0].Target)
	}
}

func TestHiddenInboundOmittedFromSubscriptionsButReachableViaTurnable(t *testing.T) {
	topo, u := turnableTopology(t)
	hidden := topo.Inbounds[100]
	hidden.Hidden = true
	topo.Inbounds[100] = hidden

	// ModeStandard should NOT include the direct profile for inbound 100,
	// but SHOULD still include the Turnable local profile pointing to it (port 10800).
	var foundDirect, foundLocal bool
	for _, p := range topo.Profiles(u, []int64{1}, ModeStandard) {
		if p.InboundID == 100 && p.Via == "" {
			foundDirect = true
		}
		if p.Via == "turnable-local" && p.Port == 10800 {
			foundLocal = true
		}
	}
	if foundDirect {
		t.Fatal("hidden inbound should not appear directly in ModeStandard profiles")
	}
	if !foundLocal {
		t.Fatal("hidden inbound should still be reachable via Turnable local profile")
	}

	// ModeAll should also omit the direct profile for inbound 100.
	for _, p := range topo.Profiles(u, []int64{1}, ModeAll) {
		if p.InboundID == 100 && p.Via == "" {
			t.Fatal("hidden inbound should not appear directly in ModeAll profiles")
		}
	}
}
