// Package tunnel turns a Turnable inbound into what Turnable itself works with: a server config, routes, users and
// the client links generated from them. The panel and the agent both go through here, so a link always matches what
// the server pushes to a connected app.
package tunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	tconfig "github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	_ "github.com/theairblow/turnable/pkg/init" // registers platforms and cloaks

	"frostbite/internal/spec"
)

// Config builds the server config of an inbound, whose gateway option must be resolved. Users and routes are not
// part of it, so they can change while the server runs.
func Config(in spec.Inbound) (tconfig.ServerConfig, error) {
	o := in.Options.TurnableDefaults()
	platforms := tconfig.NewPlatformMap()
	for _, p := range o.TPlatforms {
		sections := tconfig.Sections{"turn": raw(tconfig.TurnSection{Peers: p.Peers})}
		if p.Platform == spec.TurnableVK {
			sections[spec.TurnableVK] = raw(map[string]string{"type": "turn"})
		}
		platforms.Set(p.ID, tconfig.PlatformEntry{
			Platform: p.Platform, Name: p.ID, Priority: p.Priority, SignalingOnly: p.SignalingOnly, Sections: sections,
		})
	}
	listen := in.Listen
	if listen == "" {
		listen = "0.0.0.0"
	}
	cfg := tconfig.ServerConfig{
		Type:       tconfig.TypeRelay,
		Provider:   in.Tag,
		Platforms:  platforms,
		PubKey:     o.TPublic,
		PrivKey:    o.TPrivate,
		ListenAddr: net.JoinHostPort(listen, strconv.Itoa(in.Port)),
		Gateway:    o.TGateway,
		Cloak:      o.TCloak,
		Grace:      o.TGrace,
		Fallback:   tconfig.Fallback{Retries: o.TRetries, RandomizeOrder: o.TRandomize},
	}
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("turnable: %w", err)
	}
	return cfg, nil
}

// Routes lists an inbound's destinations. Each is named after its id, a user's own names are overrides.
func Routes(in spec.Inbound) []providers.Route {
	var out []providers.Route
	for _, r := range in.Options.TurnableRoutes() {
		out = append(out, providers.Route{
			ID: r.ID, Target: r.Target, Socket: r.Socket, PortHint: r.LocalPort, Name: providers.Name{Singular: r.ID},
		})
	}
	return out
}

// User is a user as the server of an inbound knows them, reporting false for one who may use nothing on it.
func User(in spec.Inbound, u spec.User) (providers.User, bool) {
	out := providers.User{UUID: u.UUID}
	if u.Tunnel == nil || u.UUID == "" {
		return out, false
	}

	routes := providers.Access{Overrides: map[string]json.RawMessage{}}
	for _, r := range in.Options.TurnableRoutes() {
		name, ok := u.Tunnel.Routes[r.ID]
		if !ok {
			continue
		}
		display := providers.Name{Singular: name.Name}
		if name.Strategy != "" {
			display.Multiple = &providers.NameMultiple{
				Strategy: name.Strategy, Delimiter: name.Delimiter, Priority: name.Priority, Override: name.Override,
			}
		}
		routes.Allowed = append(routes.Allowed, r.ID)
		routes.Overrides[r.ID] = raw(map[string]any{"name": display})
	}

	platforms := providers.Access{Overrides: map[string]json.RawMessage{}}
	data := false
	for _, p := range in.Options.TurnablePlatforms() {
		name, ok := u.Tunnel.Platforms[p.ID]
		if !ok {
			continue
		}
		data = data || !p.SignalingOnly
		platforms.Allowed = append(platforms.Allowed, p.ID)
		platforms.Overrides[p.ID] = raw(map[string]string{"name": name})
	}

	out.Routes = routes
	out.Servers = map[string]providers.Access{in.Tag: platforms}
	return out, data && len(routes.Allowed) > 0
}

// ClientLink generates a user's link to an inbound, holding the given routes or every one they may use. It returns
// the name apps show for it too.
func ClientLink(in spec.Inbound, u spec.User, routeIDs ...string) (link, name string, err error) {
	srv, err := Config(in)
	if err != nil {
		return "", "", err
	}
	user, ok := User(in, u)
	if !ok {
		return "", "", fmt.Errorf("turnable: the user may use nothing on %s", in.Tag)
	}
	prov := &providers.RawProvider{}
	for _, r := range Routes(in) {
		if err := prov.AddRoute(&r); err != nil {
			return "", "", fmt.Errorf("turnable: %w", err)
		}
	}
	if err := prov.AddUser(&user); err != nil {
		return "", "", fmt.Errorf("turnable: %w", err)
	}
	all := tconfig.ServersConfig{Servers: map[string]tconfig.ServerConfig{in.Tag: srv}}
	cfg, err := all.GenerateClientConfig(map[string]providers.Provider{in.Tag: prov}, u.UUID, routeIDs)
	if err != nil {
		return "", "", fmt.Errorf("turnable: %w", err)
	}
	link, err = cfg.ToURL()
	return link, cfg.Name, err
}

// raw encodes a value that cannot fail to encode.
func raw(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
