package api

import (
	"testing"

	"frostbite/internal/spec"
)

func TestTurnablePresetBuildsAValidInbound(t *testing.T) {
	var p *preset
	for i := range presets {
		if presets[i].ID == "turnable" {
			p = &presets[i]
		}
	}
	if p == nil {
		t.Fatal("no turnable preset")
	}
	for _, values := range []presetValues{{}, {"platform": "vk"}} {
		req := inboundRequest{Tag: "t", Listen: "0.0.0.0"}
		if err := p.build(values, &req); err != nil {
			t.Fatal(err)
		}
		d := spec.Daemon{Kind: "turnable", Inbounds: []spec.Inbound{req.specInbound()}}
		if err := d.Validate(); err != nil {
			t.Fatalf("%v: the preset's answers should be valid: %v", values, err)
		}
		if req.Options.TPrivate == "" || req.Options.TPrivate == req.Options.TPublic {
			t.Fatal("the preset must generate a key pair")
		}
	}
}
