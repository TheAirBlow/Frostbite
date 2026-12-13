package tunnel

import (
	"testing"

	"frostbite/internal/spec"
)

func TestCalculateMTU(t *testing.T) {
	o := spec.Options{
		TCloak: "none",
		TPlatforms: []spec.TurnablePlatformSpec{
			{ID: "vk", Platform: spec.TurnableVK, Peers: 4},
			{ID: "sig", Platform: spec.TurnableVKTeams, SignalingOnly: true},
		},
	}
	res, err := CalculateMTU(o, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if res.LinkMTU != 1500 {
		t.Fatalf("LinkMTU = %d, want 1500", res.LinkMTU)
	}
	if len(res.Platforms) != 1 || res.Platforms[0].ID != "vk" {
		t.Fatalf("expected 1 data platform (vk), got %+v", res.Platforms)
	}
	if res.MinDatagram <= 1000 || res.MinDatagram >= 1500 {
		t.Fatalf("unexpected MinDatagram: %d", res.MinDatagram)
	}
	if res.MinWireGuard != res.MinDatagram-32 {
		t.Fatalf("MinWireGuard = %d, want %d", res.MinWireGuard, res.MinDatagram-32)
	}

	// Cloak adds overhead and reduces MTU.
	o2 := o
	o2.TCloak = "srtp"
	res2, err := CalculateMTU(o2, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if res2.MinDatagram >= res.MinDatagram {
		t.Fatalf("expected srtp cloak to reduce MTU: none=%d srtp=%d", res.MinDatagram, res2.MinDatagram)
	}
}
