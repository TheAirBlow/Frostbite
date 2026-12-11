package api

import (
	"net/http/httptest"
	"testing"
	"time"

	"frostbite/internal/db"
)

func TestBrandingValidation(t *testing.T) {
	ok := []PageLook{
		{}, {Accent: "#fff"}, {Accent: "#7cc8f7", LogoURL: "https://x.test/l.png"}, {LogoURL: "data:image/png;base64,AAAA"},
		{Theme: "nord", Links: []PageLink{{Label: "Chat", URL: "tg://resolve?domain=x"}}},
	}
	for _, p := range ok {
		if err := p.brandingErr(); err != nil {
			t.Errorf("%+v should be fine, got %v", p, err)
		}
	}
	bad := []PageLook{
		{Accent: "red"}, {Accent: "#12"}, {LogoURL: "javascript:alert(1)"}, {LogoURL: "ftp://x/y.png"}, {Theme: "nope"},
		{Links: []PageLink{{Label: "x", URL: "javascript:alert(1)"}}}, {Links: []PageLink{{URL: "https://x.test"}}},
	}
	for _, p := range bad {
		if p.brandingErr() == nil {
			t.Errorf("%+v should be rejected", p)
		}
	}
}

func TestOnlyBrowsersGetTheUserPage(t *testing.T) {
	browser := "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
	for _, c := range []struct {
		url, ua, accept, hwid string
		want                  bool
	}{
		{"/u/t", browser, "text/html,*/*", "", true},
		{"/u/t?format=clash", browser, "text/html", "", false},
		{"/u/t", browser, "text/html", "abc", false},
		{"/u/t", browser, "*/*", "", false},
		{"/u/t", "Happ/3.1", "text/html", "", false},
	} {
		r := httptest.NewRequest("GET", c.url, nil)
		r.Header.Set("User-Agent", c.ua)
		r.Header.Set("Accept", c.accept)
		r.Header.Set("X-Hwid", c.hwid)
		if got := wantsPage(r); got != c.want {
			t.Errorf("%s %q %q: got %v", c.url, c.ua, c.accept, got)
		}
	}
}

func TestSubValues(t *testing.T) {
	last := time.Date(2027, 1, 31, 12, 0, 0, 0, time.UTC)
	u := db.User{Username: "a", TrafficLimit: 100 << 30, ResetStrategy: "month", LastReset: last}
	got := subValues(u, last.Add(time.Hour)).Expand("{traffic_limit} / {reset_days}, {reset_date}, {reset_in}, {days_left}")
	if want := formatBytes(100<<30) + " / 28, 2027-02-28, 28, ∞"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
