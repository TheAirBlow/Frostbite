package api

import "testing"

func TestDiffFields(t *testing.T) {
	before := map[string]any{"name": "a", "tags": []string{}, "updated_at": 1, "options": map[string]any{"password": "x", "port": 1}}
	same := map[string]any{"name": "a", "tags": nil, "updated_at": 2, "options": map[string]any{"password": "x", "port": 1}}
	if got := diffFields(before, same); len(got) != 0 {
		t.Fatalf("unchanged record reported %v", got)
	}

	after := map[string]any{"name": "b", "options": map[string]any{"password": "y", "port": 1}}
	got := diffFields(before, after)
	if len(got) != 2 || got["name"] != [2]any{"a", "b"} {
		t.Fatalf("got %v", got)
	}
	if got["options.password"] != [2]any{redacted, redacted} {
		t.Fatalf("secret leaked: %v", got["options.password"])
	}
}
