package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"reflect"
	"regexp"
	"strconv"

	"frostbite/internal/db"
	"frostbite/internal/metrics"
)

// audit records an admin action.
func (s *Server) audit(r *http.Request, action, target string, detail any) {
	admin, _ := AdminFromContext(r.Context())
	metrics.AuditEvents.WithLabelValues(action).Inc()
	raw := []byte("{}")
	if detail != nil {
		if b, err := jsonMarshal(detail); err == nil {
			raw = b
		}
	}
	err := s.Queries.InsertAudit(r.Context(), db.InsertAuditParams{AdminID: &admin.ID, AdminName: admin.Username, Action: action, Target: target, Detail: raw})
	if err != nil {
		slog.Warn("api: audit write failed", "err", err)
	}
}

// auditChange records an edit with the fields that differ, and nothing when none do.
func (s *Server) auditChange(r *http.Request, action, target string, before, after any) {
	if changes := diffFields(before, after); len(changes) > 0 {
		s.audit(r, action, target, map[string]any{"changes": changes})
	}
}

var (
	secretField = regexp.MustCompile(`(?i)password|secret|private|token|psk|uuid|hash|license|short_id`)
	// fields the server moves on its own, so they are no part of an edit
	volatileField = regexp.MustCompile(`^(created_at|updated_at|last_seen|online_at|sub_last_at|sub_last_ua|traffic_used|traffic_lifetime|desired_rev|applied_rev|spec_hash|last_error)$`)
)

const redacted = "•••"

// diffFields maps each dotted field path that differs to its old and new value.
func diffFields(before, after any) map[string][2]any {
	out := map[string][2]any{}
	walkDiff(out, "", plain(before), plain(after))
	return out
}

func walkDiff(out map[string][2]any, path string, a, b any) {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		for k := range keys {
			if path == "" && volatileField.MatchString(k) {
				continue
			}
			next := k
			if path != "" {
				next = path + "." + k
			}
			walkDiff(out, next, am[k], bm[k])
		}
		return
	}
	if reflect.DeepEqual(a, b) || (blank(a) && blank(b)) {
		return
	}
	if secretField.MatchString(path) {
		a, b = redacted, redacted
	}
	out[path] = [2]any{scrub(a), scrub(b)}
}

// plain round trips v through JSON so any two values compare alike.
func plain(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	_ = json.Unmarshal(raw, &out)
	return out
}

func blank(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// scrub hides secrets nested in a value that was added or removed whole.
func scrub(v any) any {
	switch x := v.(type) {
	case string:
		if r := []rune(x); len(r) > 200 {
			return string(r[:200]) + "…"
		}
	case map[string]any:
		for k, inner := range x {
			if secretField.MatchString(k) && !blank(inner) {
				x[k] = redacted
			} else {
				x[k] = scrub(inner)
			}
		}
	case []any:
		for i := range x {
			x[i] = scrub(x[i])
		}
	}
	return v
}

// listAudit pages through the audit log, newest first, from the entry before the given id.
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := paging(r, 50, 200)
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	rows, err := s.Queries.ListAudit(r.Context(), db.ListAuditParams{
		Before: before, Category: q.Get("category"), Search: q.Get("search"), MaxRows: limit,
	})
	if err != nil {
		internalError(w, err)
		return
	}
	ok(w, orEmpty(rows))
}
