package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"frostbite/internal/compose"
	"frostbite/internal/notify"
	"frostbite/internal/share"
	"frostbite/internal/spec"
)

// registerSettings registers panel settings endpoints.
func (s *Server) registerSettings(mux authMux) {
	mux.Admin("GET /settings", s.getSettings)
	mux.Owner("GET /settings/network", s.getNetwork)
	mux.Owner("PUT /settings/network", s.putNetwork)
	mux.Admin("PUT /settings/subscription", s.putSubSettings)
	mux.Admin("PUT /settings/routing", s.putRouting)
	mux.Admin("GET /settings/notifications", s.getNotifications)
	mux.Admin("PUT /settings/notifications", s.putNotifications)
	mux.Admin("POST /settings/notifications/test", s.testNotifications)
}

// SubSettings controls what subscriptions say and how clients treat them.
type SubSettings struct {
	spec.SubOverrides
	ClientRouting  share.Routing `json:"client_routing"`
	AllowNoHWID    bool          `json:"allow_no_hwid"` // let apps without a device id past the device limit
	UpdateHours    int           `json:"update_hours"`
	DefaultFormat  string        `json:"default_format"`  // auto or one of the formats
	NoticeProfiles bool          `json:"notice_profiles"` // show inactive users a profile that says why
	SortByCountry  bool          `json:"sort_by_country"`
	HideBridges    bool          `json:"hide_bridges"`
	PageLook
}

// hexColor matches #rgb and #rrggbb.
var hexColor = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)

// defaultSub is what a fresh panel starts with.
func defaultSub() SubSettings {
	return SubSettings{SubOverrides: spec.SubOverrides{Title: "Frostbite"}, UpdateHours: 6, DefaultFormat: "auto", NoticeProfiles: true}
}

// isTurnableClient reports whether the user agent belongs to an app that speaks Turnable links.
func isTurnableClient(ua string) bool {
	return strings.Contains(strings.ToLower(ua), "turnable")
}

// loadSetting reads a json setting into v, leaving v alone when it was never saved.
func (s *Server) loadSetting(ctx context.Context, key string, v any) error {
	raw, err := s.Queries.GetSetting(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// saveSetting stores a json setting.
func (s *Server) saveSetting(ctx context.Context, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Queries.SetSetting(ctx, dbSetSetting(key, raw))
}

// getSettings returns every group of settings.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	sub := defaultSub()
	var routing compose.Routing
	if err := s.loadSetting(r.Context(), "subscription", &sub); err != nil {
		internalError(w, err)
		return
	}
	if err := s.loadSetting(r.Context(), "routing", &routing); err != nil {
		internalError(w, err)
		return
	}
	ok(w, map[string]any{"subscription": sub, "routing": routing, "public_url": s.publicURL(r)})
}

// putSubSettings saves the subscription settings.
func (s *Server) putSubSettings(w http.ResponseWriter, r *http.Request) {
	sub := defaultSub()
	if err := decode(r, &sub); err != nil {
		badRequest(w, err.Error())
		return
	}
	if sub.UpdateHours < 1 {
		sub.UpdateHours = 1
	}
	if err := sub.brandingErr(); err != nil {
		badInput(w, err)
		return
	}
	if err := errors.Join(sub.Validate(), sub.ClientRouting.Validate()); err != nil {
		badInput(w, err)
		return
	}
	cur := defaultSub()
	if err := s.loadSetting(r.Context(), "subscription", &cur); err != nil {
		internalError(w, err)
		return
	}
	if err := s.saveSetting(r.Context(), "subscription", sub); err != nil {
		internalError(w, err)
		return
	}
	s.auditChange(r, "settings.subscription", "", cur, sub)
	ok(w, sub)
}

// putRouting saves the panel wide routing switches.
func (s *Server) putRouting(w http.ResponseWriter, r *http.Request) {
	var rt compose.Routing
	if err := decode(r, &rt); err != nil {
		badRequest(w, err.Error())
		return
	}
	var cur compose.Routing
	if err := s.loadSetting(r.Context(), "routing", &cur); err != nil {
		internalError(w, err)
		return
	}
	if err := s.saveSetting(r.Context(), "routing", rt); err != nil {
		internalError(w, err)
		return
	}
	s.Hub.MarkDirty()
	s.auditChange(r, "settings.routing", "", cur, rt)
	ok(w, rt)
}

// notificationsView is the settings as the UI sees them: the bot token is never sent back.
type notificationsView struct {
	notify.Settings
	TokenSet bool `json:"token_set"`
}

// getNotifications returns the notification settings.
func (s *Server) getNotifications(w http.ResponseWriter, r *http.Request) {
	set := s.Notify.Settings(r.Context())
	view := notificationsView{Settings: set, TokenSet: set.Telegram.Token != ""}
	view.Telegram.Token = ""
	ok(w, view)
}

// putNotifications saves the notification settings.
func (s *Server) putNotifications(w http.ResponseWriter, r *http.Request) {
	cur := s.Notify.Settings(r.Context())
	set := notify.DefaultSettings()
	if err := decode(r, &set); err != nil {
		badRequest(w, err.Error())
		return
	}
	if set.Telegram.Token == "" {
		set.Telegram.Token = cur.Telegram.Token
	}
	for i, h := range set.Webhooks {
		u, err := url.Parse(h.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			invalid(w, fmt.Sprintf("webhooks.%d.url", i), "the address must be an http or https url")
			return
		}
		set.Webhooks[i].Events = onlyKnown(h.Events)
	}
	set.Telegram.Events = onlyKnown(set.Telegram.Events)
	for _, p := range set.UsagePercent {
		if p < 1 || p > 99 {
			invalid(w, "usage_percent", "usage thresholds are percentages between 1 and 99")
			return
		}
	}
	for _, d := range set.ExpireDays {
		if d < 1 || d > 15 {
			invalid(w, "expire_days", "expiry warnings can be between 1 and 15 days before")
			return
		}
	}
	if err := s.saveSetting(r.Context(), "notifications", set); err != nil {
		internalError(w, err)
		return
	}
	s.Notify.Invalidate()
	s.auditChange(r, "settings.notifications", "", cur, set)
	view := notificationsView{Settings: set, TokenSet: set.Telegram.Token != ""}
	view.Telegram.Token = ""
	ok(w, view)
}

// onlyKnown drops event names the panel does not produce.
func onlyKnown(list []string) []string {
	out := []string{}
	for _, k := range list {
		if slices.Contains(notify.Kinds, k) {
			out = append(out, k)
		}
	}
	return out
}

// testNotifications sends a test message everywhere and reports each outcome.
func (s *Server) testNotifications(w http.ResponseWriter, r *http.Request) {
	ok(w, s.Notify.SendTest(r.Context()))
}
