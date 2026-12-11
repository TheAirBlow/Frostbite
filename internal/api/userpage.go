package api

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"frostbite/internal/frontend"
	"frostbite/internal/share"
	"frostbite/internal/spec"
)

// app is a client the user page offers.
type app struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Platforms []string `json:"platforms"`
	Import    string   `json:"import"`   // deep link, with {url}, {urlenc}, {b64} and {name} filled in; empty when the app has none
	Download  string   `json:"download"` // where to get the app
	Format    string   `json:"format"`   // what the app reads best
}

// apps is the catalog of clients the panel knows, the preferred ones first.
var apps = []app{
	{ID: "hiddify", Name: "Hiddify", Platforms: []string{"android", "ios", "windows", "macos", "linux"}, Import: "hiddify://import/{url}#{name}", Download: "https://github.com/hiddify/hiddify-app/releases", Format: share.FormatLinks},
	{ID: "happ", Name: "Happ", Platforms: []string{"ios", "android", "macos", "windows"}, Import: "happ://add/{url}", Download: "https://www.happ.su/", Format: share.FormatLinks},
	{ID: "v2rayng", Name: "v2rayNG", Platforms: []string{"android"}, Import: "v2rayng://install-config?url={urlenc}#{name}", Download: "https://github.com/2dust/v2rayNG/releases", Format: share.FormatLinks},
	{ID: "v2rayn", Name: "v2rayN", Platforms: []string{"windows", "linux", "macos"}, Download: "https://github.com/2dust/v2rayN/releases", Format: share.FormatLinks},
	{ID: "streisand", Name: "Streisand", Platforms: []string{"ios", "macos"}, Import: "streisand://import/{url}", Download: "https://apps.apple.com/app/streisand/id6450534064", Format: share.FormatLinks},
	{ID: "v2box", Name: "V2Box", Platforms: []string{"ios", "android", "macos"}, Import: "v2box://install-sub?url={urlenc}&name={name}", Download: "https://apps.apple.com/app/id6446814690", Format: share.FormatLinks},
	{ID: "v2raytun", Name: "v2RayTun", Platforms: []string{"ios", "android", "windows", "macos"}, Import: "v2raytun://import/{url}", Download: "https://v2raytun.com/", Format: share.FormatLinks},
	{ID: "shadowrocket", Name: "Shadowrocket", Platforms: []string{"ios"}, Import: "shadowrocket://add/sub://{b64}?remark={name}", Download: "https://apps.apple.com/app/shadowrocket/id932747118", Format: share.FormatLinks},
	{ID: "exclave", Name: "Exclave", Platforms: []string{"android"}, Download: "https://github.com/ExclaveNetwork/Exclave/releases", Format: share.FormatLinks},
	{ID: "singbox", Name: "sing-box", Platforms: []string{"android", "ios", "macos"}, Import: "sing-box://import-remote-profile?url={urlenc}#{name}", Download: "https://sing-box.sagernet.org/clients/", Format: share.FormatSingbox},
	{ID: "karing", Name: "Karing", Platforms: []string{"android", "ios", "windows", "macos", "linux"}, Import: "karing://install-config?url={urlenc}&name={name}", Download: "https://github.com/KaringX/karing/releases", Format: share.FormatSingbox},
	{ID: "husi", Name: "husi", Platforms: []string{"android"}, Download: "https://github.com/xchacha20-poly1305/husi/releases", Format: share.FormatLinks},
	{ID: "clashverge", Name: "Clash Verge Rev", Platforms: []string{"windows", "macos", "linux"}, Import: "clash://install-config?url={urlenc}&name={name}", Download: "https://github.com/clash-verge-rev/clash-verge-rev/releases", Format: share.FormatClash},
	{ID: "flclash", Name: "FlClash", Platforms: []string{"android", "windows", "macos", "linux"}, Import: "clash://install-config?url={urlenc}", Download: "https://github.com/chen08209/FlClash/releases", Format: share.FormatClash},
	{ID: "clashmeta", Name: "Clash Meta for Android", Platforms: []string{"android"}, Import: "clashmeta://install-config?url={urlenc}&name={name}", Download: "https://github.com/MetaCubeX/ClashMetaForAndroid/releases", Format: share.FormatClash},
	{ID: "clashparty", Name: "Clash Party", Platforms: []string{"windows", "macos", "linux"}, Import: "clash://install-config?url={urlenc}&name={name}", Download: "https://github.com/mihomo-party-org/clash-party/releases", Format: share.FormatClash},
	{ID: "stash", Name: "Stash", Platforms: []string{"ios", "macos"}, Import: "stash://install-config?url={urlenc}", Download: "https://apps.apple.com/app/id1596063349", Format: share.FormatClash},
	{ID: "throne", Name: "Throne", Platforms: []string{"windows", "linux"}, Download: "https://github.com/throneproj/Throne/releases", Format: share.FormatLinks},
}

// offeredApps is the catalog cut down to the chosen ids, in their order. No choice offers everything.
func offeredApps(ids []string) []app {
	out := make([]app, 0, len(apps))
	for _, id := range ids {
		if i := slices.IndexFunc(apps, func(a app) bool { return a.ID == id }); i >= 0 {
			out = append(out, apps[i])
		}
	}
	if len(out) == 0 {
		return apps
	}
	return out
}

// pageThemes are the themes the web interface ships.
var pageThemes = []string{
	"frostbite", "frost", "light", "dark", "dracula", "nord", "night", "business", "synthwave", "forest", "luxury",
	"cupcake", "emerald", "corporate", "lofi", "winter", "dim", "sunset", "black", "abyss", "silk",
}

// PageLink is a button of the operator's own on the user page.
type PageLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// PageLook is how the operator dressed the user page.
type PageLook struct {
	LogoURL         string     `json:"logo_url"` // https or a data image
	Accent          string     `json:"accent"`   // hex colour
	Footer          string     `json:"footer"`
	Theme           string     `json:"page_theme"` // empty leaves it to the visitor
	Intro           string     `json:"page_intro"`
	Links           []PageLink `json:"page_links"`
	Apps            []string   `json:"page_apps"` // app ids in the order to offer them, empty for all
	HideConnections bool       `json:"page_hide_connections"`
}

// brandingErr says why a value is not safe to put on the public user page.
func (p PageLook) brandingErr() error {
	if p.Accent != "" && !hexColor.MatchString(p.Accent) {
		return spec.Invalid("accent", "the accent colour must look like #7cc8f7")
	}
	if p.LogoURL != "" && !strings.HasPrefix(p.LogoURL, "https://") && !strings.HasPrefix(p.LogoURL, "http://") && !strings.HasPrefix(p.LogoURL, "data:image/") {
		return spec.Invalid("logo_url", "the logo must be an http(s) address or an image data url")
	}
	if len(p.LogoURL) > 300_000 {
		return spec.Invalid("logo_url", "the logo is too large")
	}
	if len(p.Footer) > 500 {
		return spec.Invalid("footer", "the footer can be at most 500 characters")
	}
	if p.Theme != "" && !slices.Contains(pageThemes, p.Theme) {
		return spec.Invalid("page_theme", "unknown theme")
	}
	if len([]rune(p.Intro)) > 1000 {
		return spec.Invalid("page_intro", "the welcome text can be at most 1000 characters")
	}
	if len(p.Links) > 8 {
		return spec.Invalid("page_links", "at most 8 buttons")
	}
	for _, l := range p.Links {
		if n := len([]rune(strings.TrimSpace(l.Label))); n == 0 || n > 40 {
			return spec.Invalid("page_links", "every button needs a label of up to 40 characters")
		}
		u, err := url.Parse(l.URL)
		if err != nil || len(l.URL) > 500 || !slices.Contains([]string{"http", "https", "tg", "mailto"}, u.Scheme) {
			return spec.Invalid("page_links", "%q is not an http, https, tg or mailto address", l.URL)
		}
	}
	return nil
}

// wantsPage tells a person's browser from an app fetching its subscription.
func wantsPage(r *http.Request) bool {
	return r.Header.Get("X-Hwid") == "" && r.URL.Query().Get("format") == "" &&
		strings.HasPrefix(r.UserAgent(), "Mozilla/") && strings.Contains(r.Header.Get("Accept"), "text/html")
}

// serveLink is the one address a user gets: the page in a browser, the subscription everywhere else.
func (s *Server) serveLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept, User-Agent")
	// without an embedded build the web service answers browsers before they get here
	if wantsPage(r) && frontend.Available() {
		frontend.Handler().ServeHTTP(w, r)
		return
	}
	s.serveSub(w, r)
}
