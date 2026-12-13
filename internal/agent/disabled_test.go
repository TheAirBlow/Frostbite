package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"frostbite/internal/link"
	"frostbite/internal/spec"
)

// stopRuntime records whether the core was stopped.
type stopRuntime struct {
	stops    int
	restarts int
	applied  int
}

func (r *stopRuntime) Kind() string        { return "xray" }
func (r *stopRuntime) CoreVersion() string { return "test" }
func (r *stopRuntime) Apply(context.Context, spec.Daemon, []byte) error {
	r.applied++
	return nil
}
func (r *stopRuntime) Stop() error                               { r.stops++; return nil }
func (r *stopRuntime) Stats(context.Context) (link.Stats, error) { return link.Stats{}, nil }
func (r *stopRuntime) Restart(context.Context) error             { r.restarts++; return nil }
func (r *stopRuntime) Logs(int) string                           { return "" }
func (r *stopRuntime) Close() error                              { return nil }

func TestDisabledSpecStopsCoreAndKeepsItOff(t *testing.T) {
	dir := t.TempDir()
	rt := &stopRuntime{}
	a := New(Config{DataDir: dir}, rt)

	sp := link.Spec{Revision: 3, Daemon: spec.Daemon{Kind: "xray", Disabled: true}}
	if err := a.apply(context.Background(), sp, true); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if rt.stops != 1 || rt.applied != 0 {
		t.Fatalf("stopped %d times, applied %d times, want 1 and 0", rt.stops, rt.applied)
	}

	res := a.command(context.Background(), link.Cmd{Name: link.CmdRestart})
	if !res.OK || rt.restarts != 0 {
		t.Fatalf("restart answered %+v and restarted %d times, a disabled daemon must stay off", res, rt.restarts)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "spec.json"))
	if err != nil {
		t.Fatalf("spec was not saved: %v", err)
	}
	if !strings.Contains(string(raw), `"disabled":true`) {
		t.Fatalf("saved spec does not stay disabled: %s", raw)
	}
}

func TestEnabledSpecReplacesDisabledOne(t *testing.T) {
	dir := t.TempDir()
	rt := &stopRuntime{}
	a := New(Config{DataDir: dir}, rt)

	if err := a.apply(context.Background(), link.Spec{Daemon: spec.Daemon{Kind: "xray", Disabled: true}}, true); err != nil {
		t.Fatalf("disabled spec: %v", err)
	}
	sp := link.Spec{Revision: 4, Daemon: spec.Daemon{
		Kind:     "xray",
		Inbounds: []spec.Inbound{{Tag: "in", Protocol: spec.ProtoVLESS, Listen: "127.0.0.1", Port: 8443}},
	}}
	if err := a.apply(context.Background(), sp, true); err != nil {
		t.Fatalf("enabled spec: %v", err)
	}
	if rt.applied != 1 {
		t.Fatalf("applied %d times, want 1", rt.applied)
	}

	res := a.command(context.Background(), link.Cmd{Name: link.CmdRestart})
	if !res.OK || rt.restarts != 1 {
		t.Fatalf("restart answered %+v and restarted %d times, want 1", res, rt.restarts)
	}
}
