// Package wireguard renders the config of the wireguard daemon: a native userspace WireGuard server (wireguard-go +
// gVisor netstack) that routes and accounts for every connection through an embedded sing-box instance.
package wireguard

import (
	"encoding/json"
	"fmt"

	"frostbite/internal/core"
	"frostbite/internal/core/singbox"
	"frostbite/internal/keys"
	"frostbite/internal/spec"
)

func init() {
	core.Register(core.Descriptor{
		Kind:        "wireguard",
		DisplayName: "WireGuard",
		Caps: core.Capabilities{
			Protocols:  []string{spec.ProtoWireGuard},
			Transports: []string{spec.TransportTCP},
			Securities: []string{spec.SecurityNone},
			Outbounds:  []string{spec.OutDirect, spec.OutBlock, spec.OutProxy, spec.OutWarp},
			HotUsers:   true,
		},
		Render: Render,
	})
}

// Config is what the wireguard daemon runs. Peers are not part of it, so users change live without touching a device.
type Config struct {
	LogLevel string    `json:"log_level"`
	Inbounds []Inbound `json:"inbounds"`
	// Egress is the sing-box config that sniffs, routes, resolves, dials and accounts for the tunnels, see singbox.RenderEgress.
	Egress json.RawMessage `json:"egress"`
}

// Inbound is one WireGuard tunnel listener.
type Inbound struct {
	Tag        string `json:"tag"`
	Listen     string `json:"listen,omitempty"`
	Port       int    `json:"port"`
	Address    string `json:"address"`
	Subnet     string `json:"subnet"`
	PrivateKey string `json:"private_key"`
	MTU        int    `json:"mtu"`
}

// Render builds the config for d.
func Render(d spec.Daemon) ([]byte, error) {
	egress, err := singbox.RenderEgress(d)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(egress)
	if err != nil {
		return nil, err
	}
	cfg := Config{LogLevel: logLevel(d.Log.Level), Inbounds: []Inbound{}, Egress: raw}

	for _, in := range d.Inbounds {
		if in.Protocol != spec.ProtoWireGuard {
			continue
		}
		ib, err := inbound(in)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Tag, err)
		}
		cfg.Inbounds = append(cfg.Inbounds, ib)
	}

	m, err := toMap(cfg)
	if err != nil {
		return nil, err
	}
	for i, in := range wgInbounds(d) {
		if err := core.ApplyPatch(m["inbounds"].([]any)[i].(map[string]any), in.RawPatch); err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Tag, err)
		}
	}
	if err := core.ApplyPatch(m, d.RawPatch); err != nil {
		return nil, err
	}
	return json.MarshalIndent(m, "", "  ")
}

func wgInbounds(d spec.Daemon) []spec.Inbound {
	var out []spec.Inbound
	for _, in := range d.Inbounds {
		if in.Protocol == spec.ProtoWireGuard {
			out = append(out, in)
		}
	}
	return out
}

func toMap(cfg Config) (map[string]any, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(raw, &m)
}

func inbound(in spec.Inbound) (Inbound, error) {
	if in.Options.WGPrivate == "" {
		return Inbound{}, fmt.Errorf("wireguard needs a server key")
	}
	if _, err := keys.WireGuardPublic(in.Options.WGPrivate); err != nil {
		return Inbound{}, fmt.Errorf("bad server key: %w", err)
	}
	addr, err := spec.WGServerAddress(in.Options.WGSubnet)
	if err != nil {
		return Inbound{}, err
	}
	mtu := in.Options.WGMTU
	if mtu <= 0 {
		mtu = 1420
	}
	return Inbound{
		Tag:        in.Tag,
		Listen:     in.Listen,
		Port:       in.Port,
		Address:    addr,
		Subnet:     in.Options.WGSubnet,
		PrivateKey: in.Options.WGPrivate,
		MTU:        mtu,
	}, nil
}

func logLevel(l string) string {
	switch l {
	case "debug", "warning", "error", "none":
		return l
	}
	return "info"
}
