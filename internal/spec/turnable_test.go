package spec

import (
	"crypto/mlkem"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
)

func turnableOptions(t *testing.T) Options {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return Options{
		TTarget: "127.0.0.1:51820", TSocket: "udp",
		TPrivate: base64.StdEncoding.EncodeToString(dk.Bytes()),
		TPublic:  base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
	}
}

func TestTurnableInboundValidation(t *testing.T) {
	cases := map[string]func(o *Options){
		"valid":                  func(o *Options) {},
		"valid hostname":         func(o *Options) { o.TTarget = "vpn.example.com:443" },
		"no socket":              func(o *Options) { o.TSocket = "" },
		"destination empty host": func(o *Options) { o.TTarget = ":443" },
		"destination bad host":   func(o *Options) { o.TTarget = "bad host:443" },
		"destination no port":    func(o *Options) { o.TTarget = "127.0.0.1" },
		"bad public key":         func(o *Options) { o.TPublic = "AAAA" },
		"bad private key":        func(o *Options) { o.TPrivate = "AAAA" },
		"unknown cloak":          func(o *Options) { o.TCloak = "tls" },
		"bad grace":              func(o *Options) { o.TGrace = "soon" },
		"bad retries":            func(o *Options) { o.TRetries = -2 },
		"bad gateway":            func(o *Options) { o.TGateway = "https://example.com" },
		"bad gateway port":       func(o *Options) { o.TGateway = "example.com:0" },
		"unknown platform":       func(o *Options) { o.TPlatforms = []TurnablePlatformSpec{{ID: "a", Platform: "example.com"}} },
		"only signaling": func(o *Options) {
			o.TPlatforms = []TurnablePlatformSpec{{ID: "a", Platform: TurnableVK, SignalingOnly: true}}
		},
		"same platform id": func(o *Options) {
			o.TPlatforms = []TurnablePlatformSpec{{ID: "a", Platform: TurnableVK}, {ID: "a", Platform: TurnableVKTeams}}
		},
		"bad platform name": func(o *Options) {
			o.TPlatforms = []TurnablePlatformSpec{{ID: "a", Platform: TurnableVK, Name: "{route}"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := turnableOptions(t)
			mutate(&o)
			err := o.validateTurnable()
			wantValid := name == "valid" || name == "valid hostname"
			if wantValid != (err == nil) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestTurnableCredentialIsItsOwn(t *testing.T) {
	id, pass := CredentialsFor(ProtoTurnable, "", "11111111-1111-4111-8111-111111111111", "master")
	again, _ := CredentialsFor(ProtoTurnable, "", "11111111-1111-4111-8111-111111111111", "master")
	other, _ := CredentialsFor(ProtoTurnable, "", "11111111-1111-4111-8111-111111111111", "rotated")
	if _, err := uuid.Parse(id); err != nil {
		t.Fatalf("turnable needs a uuid: %v", err)
	}
	if id != again || id == other {
		t.Fatal("the credential must follow the master secret and nothing else")
	}
	if id == "11111111-1111-4111-8111-111111111111" {
		t.Fatal("the account uuid must not double as the turnable secret")
	}
	if pass != "master" {
		t.Fatal("the password is not used")
	}
}

func TestTurnableListensOnUDP(t *testing.T) {
	if (Inbound{Protocol: ProtoTurnable}).Network() != "udp" {
		t.Fatal("turnable wrappers run over UDP")
	}
}

func fieldOf(err error) string {
	path, _, _ := FieldOf(err)
	return path
}

func TestTurnableRoutesNameTheFieldThatIsWrong(t *testing.T) {
	good := TurnableRouteSpec{ID: "web", Target: "10.0.0.5:443", Socket: "tcp"}
	cases := map[string]struct {
		routes []TurnableRouteSpec
		field  string
	}{
		"two good routes":      {[]TurnableRouteSpec{good, {ID: "wg", Target: "127.0.0.1:51820", Socket: "udp"}}, ""},
		"no routes":            {nil, "options.t_routes"},
		"bad id":               {[]TurnableRouteSpec{{ID: "Web Server", Target: "10.0.0.5:443", Socket: "tcp"}}, "options.t_routes.0.id"},
		"duplicate id":         {[]TurnableRouteSpec{good, good}, "options.t_routes.1.id"},
		"second target bad":    {[]TurnableRouteSpec{good, {ID: "wg", Target: "nope", Socket: "udp"}}, "options.t_routes.1.target"},
		"no socket":            {[]TurnableRouteSpec{{ID: "wg", Target: "10.0.0.5:1"}}, "options.t_routes.0.socket"},
		"bad strategy":         {[]TurnableRouteSpec{{ID: "wg", Target: "10.0.0.5:1", Socket: "udp", Combine: &TurnableCombine{Strategy: "pick"}}}, "options.t_routes.0.combine.strategy"},
		"force without a name": {[]TurnableRouteSpec{{ID: "wg", Target: "10.0.0.5:1", Socket: "udp", Combine: &TurnableCombine{Strategy: CombineForce}}}, "options.t_routes.0.combine.override"},
		"same suggested port": {[]TurnableRouteSpec{
			{ID: "a", Target: "127.0.0.1:1", Socket: "udp", LocalPort: 9}, {ID: "b", Target: "127.0.0.1:2", Socket: "udp", LocalPort: 9},
		}, "options.t_routes.1.local_port"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := turnableOptions(t)
			o.TTarget, o.TSocket = "", ""
			o.TRoutes = c.routes
			err := o.validateTurnable()
			if c.field == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || fieldOf(err) != c.field {
				t.Fatalf("want an error on %s, got %v", c.field, err)
			}
		})
	}
}

func TestOlderFlatDestinationBecomesTheMainRoute(t *testing.T) {
	o := turnableOptions(t) // uses TTarget and TSocket
	routes := o.TurnableRoutes()
	if len(routes) != 1 || routes[0].ID != TurnableRoute || routes[0].Target != "127.0.0.1:51820" {
		t.Fatalf("got %+v", routes)
	}
	m := o.MigrateTurnable()
	if m.TTarget != "" || m.TSocket != "" || len(m.TRoutes) != 1 || m.TRoutes[0].ID != TurnableRoute {
		t.Fatalf("migration left %+v", m)
	}
	if err := m.validateTurnable(); err != nil {
		t.Fatal(err)
	}
}

func TestRouteKindsAreValidated(t *testing.T) {
	base := TurnableRouteSpec{ID: "a", Target: "127.0.0.1:1", Socket: "udp"}
	with := func(f func(r *TurnableRouteSpec)) []TurnableRouteSpec {
		r := base
		f(&r)
		return []TurnableRouteSpec{r}
	}
	cases := map[string]struct {
		routes []TurnableRouteSpec
		field  string
	}{
		"external needs nothing more": {with(func(r *TurnableRouteSpec) { r.Kind = RouteExternal }), ""},
		"inbound complete":            {with(func(r *TurnableRouteSpec) { r.Kind, r.InboundID, r.LocalPort = RouteInbound, 7, 10800 }), ""},
		"inbound without inbound":     {with(func(r *TurnableRouteSpec) { r.Kind, r.LocalPort = RouteInbound, 10800 }), "options.t_routes.0.inbound_id"},
		"inbound without port":        {with(func(r *TurnableRouteSpec) { r.Kind, r.InboundID = RouteInbound, 7 }), "options.t_routes.0.local_port"},
		"custom complete": {with(func(r *TurnableRouteSpec) {
			r.Kind, r.URL, r.LocalPort = RouteCustom, "vless://{uuid}@{host}:{port}#{name}", 10800
		}), ""},
		"custom without url":    {with(func(r *TurnableRouteSpec) { r.Kind, r.LocalPort = RouteCustom, 10800 }), "options.t_routes.0.url"},
		"custom without scheme": {with(func(r *TurnableRouteSpec) { r.Kind, r.URL, r.LocalPort = RouteCustom, "{host}:{port}", 10800 }), "options.t_routes.0.url"},
		"custom unknown placeholder": {with(func(r *TurnableRouteSpec) {
			r.Kind, r.URL, r.LocalPort = RouteCustom, "vless://{nope}@{host}:{port}", 10800
		}), "options.t_routes.0.url"},
		"unknown kind": {with(func(r *TurnableRouteSpec) { r.Kind = "magic" }), "options.t_routes.0.kind"},
		"same local port twice": {[]TurnableRouteSpec{
			{ID: "a", Target: "127.0.0.1:1", Socket: "udp", Kind: RouteInbound, InboundID: 7, LocalPort: 10800},
			{ID: "b", Target: "127.0.0.1:2", Socket: "udp", Kind: RouteInbound, InboundID: 8, LocalPort: 10800},
		}, "options.t_routes.1.local_port"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := turnableOptions(t)
			o.TTarget, o.TSocket = "", ""
			o.TRoutes = c.routes
			err := o.validateTurnable()
			if c.field == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || fieldOf(err) != c.field {
				t.Fatalf("want an error on %s, got %v", c.field, err)
			}
		})
	}
}
