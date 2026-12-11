package share

import (
	"strings"
	"testing"

	"frostbite/internal/spec"
)

// A plaintext loopback inbound behind a TLS proxy is advertised with TLS on the proxy's port.
func TestHostBehindProxy(t *testing.T) {
	in := spec.Inbound{
		Tag: "in", Protocol: spec.ProtoVLESS, Listen: "127.0.0.1", Port: 10000,
		Transport: spec.Transport{Type: spec.TransportXHTTP, Path: "/p", XHTTP: &spec.XHTTP{PaddingBytes: "100-200", NoSSEHeader: true}},
		Security:  spec.Security{Type: spec.SecurityNone},
	}
	up, err := Upstream(Endpoint{Inbound: in, Host: Host{Address: "vpn.example.com", Security: spec.SecurityTLS}}, spec.User{UUID: "id", Flow: "xtls-rprx-vision"})
	if err != nil {
		t.Fatal(err)
	}
	link, err := Link(up)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"@vpn.example.com:443?", "security=tls", "sni=vpn.example.com", "xPaddingBytes"} {
		if !strings.Contains(link, want) {
			t.Errorf("link lacks %s: %s", want, link)
		}
	}
	for _, bad := range []string{"noSSEHeader", "flow="} {
		if strings.Contains(link, bad) {
			t.Errorf("link carries %s: %s", bad, link)
		}
	}
}

// A shadowsocks 2022 client needs the server's key as well as its own.
func TestShadowsocks2022Password(t *testing.T) {
	in := spec.Inbound{Tag: "in", Protocol: spec.ProtoShadowsocks, Port: 8388, Options: spec.Options{Method: "2022-blake3-aes-256-gcm", ServerKey: "server="}}
	up, err := Upstream(Endpoint{Inbound: in, NodeAddress: "203.0.113.1"}, spec.User{Password: "user="})
	if err != nil {
		t.Fatal(err)
	}
	if up.Password != "server=:user=" || up.Options.ServerKey != "" {
		t.Errorf("password %q, server key %q", up.Password, up.Options.ServerKey)
	}
}

// Every client setting written into a link has to come back out of it.
func TestLinkRoundTrip(t *testing.T) {
	tls := spec.Security{Type: spec.SecurityTLS, SNI: "example.com", PinnedCert: "ab"}
	reality := spec.Security{Type: spec.SecurityReality, Fingerprint: "chrome", Reality: &spec.Reality{ServerNames: []string{"example.com"}, PublicKey: "pub", ShortIDs: []string{"ab"}}}
	cases := []spec.Upstream{
		{Protocol: spec.ProtoHysteria2, Password: "a b+c", Security: tls, Options: spec.Options{HopInterval: "30s", Ports: "20000-30000"}},
		{Protocol: spec.ProtoTrojan, Password: "p", Security: tls, Options: spec.Options{Fragment: &spec.Frag{Enabled: true, Packets: "1-3", Length: "10-20", Interval: "5"}}},
		{Protocol: spec.ProtoTUIC, UUID: "id", Password: "a b", Security: tls, Options: spec.Options{UDPRelay: "quic", ZeroRTT: true}},
		{Protocol: spec.ProtoAnyTLS, Password: "p", Security: reality, Options: spec.Options{IdleCheck: "30s", IdleTimeout: "40s", MinIdle: 2}},
		{Protocol: spec.ProtoNaive, Username: "u1", Password: "p", Security: tls, Options: spec.Options{NaiveConc: 4, NaiveQUIC: true, NaiveExtra: map[string]string{"X-A": "1", "X-B": "2"}}},
		{Protocol: spec.ProtoShadowsocks, Password: "s=:u=", Options: spec.Options{Method: "2022-blake3-aes-128-gcm", UoT: true}},
		{Protocol: spec.ProtoVMess, UUID: "id", Security: reality, Transport: spec.Transport{Type: spec.TransportGRPC, ServiceName: "svc"}},
		{Protocol: spec.ProtoVMess, UUID: "id", Transport: spec.Transport{Type: spec.TransportTCP, TCPHeader: spec.NewHTTPDisguise("a.com,b.com", "/x")}},
		{Protocol: spec.ProtoVLESS, UUID: "id", Transport: spec.Transport{Type: spec.TransportKCP, KCP: &spec.KCP{MTU: 1200, TTI: 30, Header: "dtls"}}},
		{Protocol: spec.ProtoSOCKS},
	}
	for _, up := range cases {
		up.Name, up.Address, up.Port = "n", "203.0.113.1", 443
		link, err := Link(up)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseLink(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		again, err := Link(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if again != link {
			t.Errorf("link changed on the way back\n%s\n%s", link, again)
		}
	}
}
