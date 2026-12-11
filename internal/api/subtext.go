package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"frostbite/internal/db"
	"frostbite/internal/share"
	"frostbite/internal/spec"
)

// subTexts is what a user's subscription says: the panel's settings, then their squads', then their own,
// with the placeholders filled in.
func (s *Server) subTexts(ctx context.Context, u db.User, set SubSettings) (spec.SubOverrides, error) {
	squads, err := s.Queries.ListUserSquadSubs(ctx, u.ID)
	if err != nil {
		return spec.SubOverrides{}, err
	}
	out := set.SubOverrides
	for _, o := range squads {
		out = out.Merge(o)
	}
	out = out.Merge(u.Sub)

	values := subValues(u, time.Now())
	out.Title, out.Announce = values.Expand(out.Title), values.Expand(out.Announce)
	for k, v := range out.Headers {
		out.Headers[k] = values.Expand(v)
	}
	for k, v := range out.Params {
		out.Params[k] = values.Expand(v)
	}
	return out, nil
}

// subValues are the values of spec.SubPlaceholders for a user.
func subValues(u db.User, now time.Time) spec.Placeholders {
	limit, left := "∞", "∞"
	if u.TrafficLimit > 0 {
		limit, left = formatBytes(u.TrafficLimit), formatBytes(max(0, u.TrafficLimit-u.TrafficUsed))
	}
	p := spec.Placeholders{
		"user": u.Username, "status": u.Status, "traffic_used": formatBytes(u.TrafficUsed), "traffic_limit": limit,
		"traffic_left": left, "traffic_period": "", "reset_days": "", "reset_date": "", "reset_in": "",
		"expire_date": "∞", "days_left": "∞",
	}
	if next, ok := nextReset(u.LastReset, u.ResetStrategy); ok {
		p["traffic_period"] = u.ResetStrategy
		p["reset_days"] = strconv.Itoa(daysUp(next.Sub(u.LastReset)))
		p["reset_date"] = next.Format(time.DateOnly)
		p["reset_in"] = strconv.Itoa(daysUp(next.Sub(now)))
	}
	if u.ExpireAt != nil {
		p["expire_date"] = u.ExpireAt.Format(time.DateOnly)
		p["days_left"] = strconv.Itoa(daysUp(u.ExpireAt.Sub(now)))
	}
	return p
}

// daysUp counts started days, never below zero.
func daysUp(d time.Duration) int {
	return max(0, int(math.Ceil(d.Hours()/24)))
}

// nextReset is when a user's traffic goes back to zero, counted the way ResetDueUsers does.
func nextReset(last time.Time, strategy string) (time.Time, bool) {
	switch strategy {
	case "day":
		return last.AddDate(0, 0, 1), true
	case "week":
		return last.AddDate(0, 0, 7), true
	case "month":
		return addMonths(last, 1), true
	case "year":
		return addMonths(last, 12), true
	}
	return time.Time{}, false
}

// addMonths stops at the end of a shorter month, as Postgres intervals do.
func addMonths(t time.Time, n int) time.Time {
	out := t.AddDate(0, n, 0)
	if out.Day() != t.Day() {
		out = out.AddDate(0, 0, -out.Day())
	}
	return out
}

// trafficSplit divides the used total into upload and download by what was measured since the last reset.
func (s *Server) trafficSplit(ctx context.Context, u db.User) (up, down int64) {
	t, err := s.Queries.UserTrafficSince(ctx, db.UserTrafficSinceParams{UserID: u.ID, Since: u.LastReset})
	if err != nil || t.Up+t.Down == 0 {
		return 0, u.TrafficUsed
	}
	up = int64(float64(u.TrafficUsed) * float64(t.Up) / float64(t.Up+t.Down))
	return up, u.TrafficUsed - up
}

// subHeaders builds the headers sent with a subscription.
func (s *Server) subHeaders(ctx context.Context, u db.User, set SubSettings, text spec.SubOverrides, ua string) map[string]string {
	title, announce := text.Title, text.Announce
	if strings.Contains(strings.ToLower(ua), "happ") {
		title, announce = clip(title, 25), clip(announce, 200)
	}
	var expire int64
	if u.ExpireAt != nil {
		expire = u.ExpireAt.Unix()
	}
	up, down := s.trafficSplit(ctx, u)
	h := map[string]string{
		"Profile-Update-Interval": strconv.Itoa(set.UpdateHours),
		"Profile-Title":           base64Header(title),
		"Content-Disposition":     fmt.Sprintf(`attachment; filename="%s"`, url.PathEscape(u.Username)),
		"Subscription-Userinfo":   share.UserInfo(up, down, u.TrafficLimit, expire),
	}
	set2 := func(name, value string) {
		if value != "" {
			h[http.CanonicalHeaderKey(name)] = value
		}
	}
	set2("Support-Url", text.SupportURL)
	set2("Profile-Web-Page-Url", text.WebPageURL)
	if announce != "" {
		set2("Announce", base64Header(announce))
	}
	set2("Routing", set.ClientRouting.HappLink(title))
	for k, v := range text.Params {
		// a theme is json that may span lines
		set2(k, strings.NewReplacer("\r", "", "\n", "").Replace(v))
	}
	for k, v := range text.Headers {
		set2(k, v)
	}
	return h
}

func base64Header(v string) string {
	return "base64:" + base64.StdEncoding.EncodeToString([]byte(v))
}

// clip cuts s to n characters.
func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// subSchema describes the app options and placeholders the settings screens offer.
func (s *Server) subSchema(w http.ResponseWriter, _ *http.Request) {
	ok(w, map[string]any{"params": spec.SubParamFields(), "placeholders": spec.SubPlaceholders, "apps": apps, "themes": pageThemes})
}

// putSquadSub replaces what a squad's members see.
func (s *Server) putSquadSub(w http.ResponseWriter, r *http.Request) {
	s.putOverrides(w, r, "squad.sub", func(id int64) (string, spec.SubOverrides, error) {
		sq, err := s.Queries.GetSquad(r.Context(), id)
		return sq.Name, sq.Sub, err
	}, func(id int64, o spec.SubOverrides) (int64, error) {
		return s.Queries.SetSquadSub(r.Context(), db.SetSquadSubParams{ID: id, Sub: o})
	})
}

// putUserSub replaces what one user sees.
func (s *Server) putUserSub(w http.ResponseWriter, r *http.Request) {
	s.putOverrides(w, r, "user.sub", func(id int64) (string, spec.SubOverrides, error) {
		u, err := s.Queries.GetUser(r.Context(), id)
		return u.Username, u.Sub, err
	}, func(id int64, o spec.SubOverrides) (int64, error) {
		return s.Queries.SetUserSub(r.Context(), db.SetUserSubParams{ID: id, Sub: o})
	})
}

func (s *Server) putOverrides(w http.ResponseWriter, r *http.Request, action string,
	load func(int64) (string, spec.SubOverrides, error), save func(int64, spec.SubOverrides) (int64, error),
) {
	id, good := pathID(r)
	if !good {
		badRequest(w, "invalid id in path")
		return
	}
	var o spec.SubOverrides
	if err := decode(r, &o); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := o.Validate(); err != nil {
		badInput(w, err)
		return
	}
	name, cur, err := load(id)
	if err != nil {
		dbError(w, err)
		return
	}
	rows, err := save(id, o)
	if err != nil {
		dbError(w, err)
		return
	}
	if rows == 0 {
		notFound(w, "not found")
		return
	}
	s.auditChange(r, action, name, cur, o)
	ok(w, o)
}
