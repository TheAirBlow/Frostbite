package share

import (
	"strings"
	"testing"

	"frostbite/internal/spec"
)

func TestClientRouting(t *testing.T) {
	rt := Routing{Enabled: true, DefaultDirect: true,
		ProxyDomains: []string{"example.com", "geosite:google"}, ProxyIPs: []string{"geoip:us", "1.1.1.1"}, BlockDomains: []string{"full:ads.test"}}
	if err := rt.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Routing{DirectDomains: []string{"a,b"}}).Validate(); err == nil {
		t.Error("a comma would break clash rules")
	}
	ups := []spec.Upstream{{Name: "p", Protocol: spec.ProtoTrojan, Address: "x.test", Port: 443, Password: "pw", Transport: spec.Transport{Type: spec.TransportTCP}, Security: spec.Security{Type: spec.SecurityTLS}}}
	for format, want := range map[string][]string{
		FormatClash:   {"DOMAIN-SUFFIX,example.com,proxy", "GEOIP,US,proxy", "IP-CIDR,1.1.1.1/32,proxy", "DOMAIN,ads.test,REJECT", "MATCH,DIRECT"},
		FormatSingbox: {`"geosite-google.srs`, `"action": "reject"`, `"final": "direct"`},
		FormatXray:    {`"domain:example.com"`, `"geosite:google"`, `"network": "tcp,udp"`},
	} {
		body, err := Render(format, ups, nil, rt)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(strings.ReplaceAll(string(body), "/geosite-google.srs", `"geosite-google.srs`), w) {
				t.Errorf("%s lacks %q:\n%s", format, w, body)
			}
		}
	}
	if !strings.HasPrefix(rt.HappLink("t"), "happ://routing/onadd/") || (Routing{}).HappLink("t") != "" {
		t.Error("happ link")
	}
}

func TestDetectHiddify(t *testing.T) {
	if got := DetectFormat("HiddifyNext/4.0.0 (android) like ClashMeta v2ray sing-box"); got != FormatLinks {
		t.Errorf("hiddify got %s", got)
	}
}
