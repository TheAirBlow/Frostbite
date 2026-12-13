package wireguard

import (
	"encoding/json"
	"testing"

	"frostbite/internal/core"
	"frostbite/internal/keys"
	"frostbite/internal/spec"
)

func TestRenderBasicAndEgress(t *testing.T) {
	pair, err := keys.WireGuard()
	if err != nil {
		t.Fatal(err)
	}
	d := spec.Daemon{
		Log: spec.Log{Level: "debug"},
		Inbounds: []spec.Inbound{
			{
				Tag:      "wg0",
				Protocol: spec.ProtoWireGuard,
				Listen:   "0.0.0.0",
				Port:     51820,
				Sniffing: spec.Sniffing{Enabled: true},
				Options: spec.Options{
					WGSubnet:  "10.8.0.0/16",
					WGPrivate: pair.Private,
					WGPublic:  pair.Public,
				},
				Users: []spec.User{
					{ID: 1, Name: "alice", Password: pair.Private},
				},
			},
		},
		Outbounds: []spec.Outbound{
			{Tag: "direct", Kind: spec.OutDirect},
			{Tag: "block", Kind: spec.OutBlock},
		},
		Rules: []spec.Rule{
			{DomainSuffix: []string{"example.com"}, Outbound: "block"},
		},
		Final: "direct",
	}

	raw, err := core.Get("wireguard").Render(d)
	if err != nil {
		t.Fatal(err)
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("log_level = %q, want debug", cfg.LogLevel)
	}
	if len(cfg.Inbounds) != 1 {
		t.Fatalf("inbounds = %d, want 1", len(cfg.Inbounds))
	}
	ib := cfg.Inbounds[0]
	if ib.Tag != "wg0" || ib.Port != 51820 || ib.Address != "10.8.0.1/16" || ib.MTU != 1420 || ib.PrivateKey != pair.Private {
		t.Fatalf("unexpected inbound: %+v", ib)
	}

	// Users are not part of rendered config so user changes don't churn it.
	d2 := d
	d2.Inbounds = []spec.Inbound{d.Inbounds[0]}
	d2.Inbounds[0].Users = nil
	raw2, err := Render(d2)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(raw2) {
		t.Fatal("user changes should not change the rendered wireguard config")
	}

	// Egress has sniffing and routing rule.
	var eg map[string]any
	if err := json.Unmarshal(cfg.Egress, &eg); err != nil {
		t.Fatal(err)
	}
	route, _ := eg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	if len(rules) < 2 {
		t.Fatalf("expected sniff + block rules in egress, got %v", rules)
	}
}

func TestRenderValidation(t *testing.T) {
	d := spec.Daemon{
		Inbounds: []spec.Inbound{{Tag: "wg0", Protocol: spec.ProtoWireGuard, Port: 51820}},
	}
	if _, err := Render(d); err == nil {
		t.Fatal("expected error for missing private key")
	}
}
