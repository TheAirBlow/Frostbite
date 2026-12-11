package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func request(remote string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func TestResolveClientIP(t *testing.T) {
	n := builtinNetwork()
	n.TrustedProxies = append(n.TrustedProxies, "198.51.100.7")
	for name, c := range map[string]struct {
		remote  string
		headers map[string]string
		want    string
	}{
		"direct visitor":              {"172.18.0.3:1", map[string]string{peerHeader: "203.0.113.9", "X-Real-IP": "1.1.1.1"}, "203.0.113.9"},
		"public caller sets the peer": {"203.0.113.9:1", map[string]string{peerHeader: "127.0.0.1"}, "203.0.113.9"},
		"local proxy":                 {"172.18.0.3:1", map[string]string{peerHeader: "172.18.0.1", "X-Real-IP": "203.0.113.9"}, "203.0.113.9"},
		"spoofed left of the list":    {"127.0.0.1:1", map[string]string{"X-Forwarded-For": "1.1.1.1, 203.0.113.9"}, "203.0.113.9"},
		"remote proxy then local": {
			"127.0.0.1:1", map[string]string{"X-Real-IP": "198.51.100.7", "X-Forwarded-For": "203.0.113.9, 198.51.100.7"}, "203.0.113.9",
		},
		"visitor on the lan": {"127.0.0.1:1", map[string]string{"X-Real-IP": "192.168.1.5"}, "192.168.1.5"},
	} {
		if got := n.resolve(request(c.remote, c.headers)).ClientIP; got != c.want {
			t.Errorf("%s: client = %s, want %s", name, got, c.want)
		}
	}
}

func TestResolvePrefix(t *testing.T) {
	n := builtinNetwork()
	for value, want := range map[string]string{
		"/otsosite/": "/otsosite", "/a/b": "/a/b", "/": "", "//evil.example": "", `/a"><script>`: "", "/../x": "",
	} {
		if got := n.resolve(request("127.0.0.1:1", map[string]string{"X-Forwarded-Prefix": value})).Prefix; got != want {
			t.Errorf("prefix of %q = %q, want %q", value, got, want)
		}
	}
	if got := n.resolve(request("203.0.113.9:1", map[string]string{"X-Forwarded-Prefix": "/x"})).Prefix; got != "" {
		t.Errorf("untrusted prefix = %q", got)
	}
}

func TestCleanSubURL(t *testing.T) {
	n := builtinNetwork()
	n.SubURL = "https://example.com/otsosite/u/"
	if err := n.clean(); err != nil || n.SubURL != "https://example.com/otsosite" {
		t.Errorf("sub url = %q, %v", n.SubURL, err)
	}
	for _, bad := range []string{"example.com", "https://example.com/?a=1", "https://example.com/a b"} {
		n.SubURL = bad
		if n.clean() == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAddresses(t *testing.T) {
	n := builtinNetwork()
	n.BaseURL, n.SubURL = "https://vpn.example/panel", "https://mirror.example/files"
	for name, c := range map[string]struct {
		headers       map[string]string
		address, link string
	}{
		"direct":     {nil, "https://vpn.example/panel", "https://mirror.example/files"},
		"same host":  {map[string]string{"X-Forwarded-Host": "vpn.example"}, "https://vpn.example/panel", "https://mirror.example/files"},
		"other host": {map[string]string{"X-Forwarded-Host": "third.example"}, "https://third.example", "https://third.example"},
		"all three": {
			map[string]string{"X-Forwarded-Proto": "http", "X-Forwarded-Host": "third.example", "X-Forwarded-Prefix": "/x"},
			"http://third.example/x", "http://third.example/x",
		},
		"mirror whose host was rewritten": {
			map[string]string{"X-Forwarded-Host": "vpn.example", "X-Forwarded-Prefix": "/files"},
			"https://vpn.example/files", "https://mirror.example/files",
		},
	} {
		f := n.resolve(request("127.0.0.1:1", c.headers))
		if got, _ := n.address(f); got != c.address {
			t.Errorf("%s: address = %s, want %s", name, got, c.address)
		}
		if got := n.linkBase(f); got != c.link {
			t.Errorf("%s: link = %s, want %s", name, got, c.link)
		}
	}
}
