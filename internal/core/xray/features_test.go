package xray

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"frostbite/internal/keys"
	"frostbite/internal/spec"
)

// everySetting turns on every Xray knob the spec has, one inbound per transport.
func everySetting(t *testing.T) []spec.Inbound {
	dec, enc, err := keys.VLESSEncryption()
	if err != nil {
		t.Fatal(err)
	}
	seed, verify, err := keys.MLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := keys.Reality()
	if err != nil {
		t.Fatal(err)
	}
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	users := []spec.User{{ID: 1, Name: "u1", UUID: "5783a3e7-e373-51cd-8642-c83782b807c5", Password: "secret"}}
	sock := &spec.Sockopt{
		TCPFastOpen: true, MPTCP: true, Congestion: "bbr", KeepAliveInterval: 30, KeepAliveIdle: 60, UserTimeout: 10000,
		MaxSeg: 1440, WindowClamp: 600, Mark: 1, Interface: "lo", V6Only: false, TrustedXFF: []string{"X-Real-IP"},
		Custom: raw(`[{"system":"linux","type":"int","level":"6","opt":"1","value":"1"}]`),
	}
	xhttp := &spec.XHTTP{
		PaddingBytes: "100-200", PaddingObfs: true, PaddingKey: "k", PaddingHeader: "X-Pad", PaddingPlacement: "header", PaddingMethod: "tokenish",
		UplinkMethod: "PUT", SessionPlacement: "header", SessionKey: "X-S", SeqPlacement: "query", SeqKey: "q", DataPlacement: "header", DataKey: "X-D",
		ChunkSize: "4096", NoGRPCHeader: true, NoSSEHeader: true, MaxPostBytes: "4000", MinPostInterval: "10-20", MaxBufferedPosts: 20,
		StreamUpSecs: "20-80", MaxHeaderBytes: 16384,
		XMUX:             &spec.XMUX{MaxConcurrency: "16-32", ReuseTimes: "64", RequestTimes: "600-900", ReusableSecs: "1800", KeepAlive: 30},
		DownloadSettings: raw(`{"address":"example.com","port":443,"network":"xhttp","security":"tls","xhttpSettings":{"path":"/x"}}`),
		Extra:            raw(`{"scMaxBufferedPosts":25}`),
	}
	return []spec.Inbound{
		{
			Tag: "xhttp", Protocol: spec.ProtoVLESS, Listen: "127.0.0.1", Port: 21001, Users: users,
			Transport: spec.Transport{Type: spec.TransportXHTTP, Path: "/x", Host: "example.com", Mode: "packet-up", XHTTP: xhttp, Sockopt: sock},
			Options:   spec.Options{Decryption: dec, Encryption: enc, Flow: "xtls-rprx-vision"},
			Sniffing:  spec.Sniffing{Enabled: true, Protocols: []string{"http", "tls"}, Excluded: []string{"domain:example.org"}, MetadataOnly: true},
		},
		{
			Tag: "reality", Protocol: spec.ProtoVLESS, Port: 21002, Users: users, Transport: spec.Transport{Type: spec.TransportTCP},
			Security: spec.Security{Type: spec.SecurityReality, Reality: &spec.Reality{
				Dest: "example.com:443", ServerNames: []string{"example.com"}, PrivateKey: pair.Private, PublicKey: pair.Public, ShortIDs: []string{"ab"},
				MinClientVer: "1.8.0", MaxClientVer: "99.0.0", MaxTimeDiff: 60000, Mldsa65Seed: seed, Mldsa65Verify: verify,
				LimitUpload: raw(`{"afterBytes":1000,"bytesPerSec":1000,"burstBytesPerSec":2000}`), LimitDownload: raw(`{"bytesPerSec":1000}`),
			}},
		},
		{
			Tag: "tls", Protocol: spec.ProtoTrojan, Port: 21003, Users: users,
			Transport: spec.Transport{Type: spec.TransportTCP, TCPHeader: raw(`{"type":"none"}`), FinalMask: raw(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200","delay":"10-20"}}]}`)},
			Options:   spec.Options{Fallbacks: raw(`[{"dest":8080,"xver":1}]`)},
			Security: spec.Security{Type: spec.SecurityTLS, SNI: "example.com", ALPN: []string{"h2", "http/1.1"}, MinVersion: "1.2", MaxVersion: "1.3",
				Ciphers: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, Curves: []string{"X25519"}, RejectSNI: true, Resumption: true},
		},
		{
			Tag: "grpc", Protocol: spec.ProtoVLESS, Port: 21004, Users: users,
			Transport: spec.Transport{Type: spec.TransportGRPC, ServiceName: "s", GRPC: &spec.GRPC{Authority: "a", MultiMode: true, IdleTimeout: 60,
				HealthCheckTimeout: 20, PermitWithoutStream: true, InitialWindows: 65536, UserAgent: "ua"}},
		},
		{
			Tag: "kcp", Protocol: spec.ProtoVMess, Port: 21005, Users: users,
			Transport: spec.Transport{Type: spec.TransportKCP, KCPSeed: "seed", KCP: &spec.KCP{Header: "wechat", MTU: 1350, TTI: 50, Up: 5, Down: 20,
				Congestion: true, ReadBuffer: 2, WriteBuffer: 2}},
		},
		{Tag: "kcp-plain", Protocol: spec.ProtoVMess, Port: 21006, Users: users, Transport: spec.Transport{Type: spec.TransportKCP}},
		{Tag: "ws", Protocol: spec.ProtoVMess, Port: 21007, Users: users, Transport: spec.Transport{Type: spec.TransportWS, Path: "/w", EarlyData: 2048, Heartbeat: 30}},
		{Tag: "up", Protocol: spec.ProtoVLESS, Port: 21008, Users: users, Transport: spec.Transport{Type: spec.TransportHTTPUpgrade, Path: "/u"}},
	}
}

// TestXrayAcceptsEverySetting needs an xray binary, named by XRAY_BIN or on PATH.
func TestXrayAcceptsEverySetting(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("xray"); err != nil {
			t.Skip("no xray binary")
		}
	}
	cert, key := filepath.Join(t.TempDir(), "c.pem"), filepath.Join(t.TempDir(), "k.pem")
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=example.com", "-days", "1").CombinedOutput(); err != nil {
		t.Skip("no openssl: ", string(out))
	}
	d := sample()
	d.Inbounds = everySetting(t)
	d.Inbounds[2].Security.CertPath, d.Inbounds[2].Security.KeyPath = cert, key
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	check := func(name string, cfg []byte) {
		path := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(path, cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "run", "-test", "-c", path).CombinedOutput(); err != nil {
			t.Errorf("xray rejected %s: %s", name, out)
		}
	}
	cfg, err := Render(d)
	if err != nil {
		t.Fatal(err)
	}
	check("server", cfg)

	for _, in := range d.Inbounds {
		up := spec.Upstream{
			Protocol: in.Protocol, Address: "127.0.0.1", Port: in.Port, UUID: d.Inbounds[0].Users[0].UUID, Password: "secret",
			Transport: in.Transport, Security: in.Security, Options: in.Options,
		}
		up.Transport.Sockopt = nil
		up.Options.Mux = &spec.Mux{Enabled: in.Transport.Type == spec.TransportWS, XUDP: 16, XUDP443: "skip"}
		if in.Security.Type == spec.SecurityTLS {
			up.Security.PinnedCert = "0000000000000000000000000000000000000000000000000000000000000000"
			up.Security.VerifyName, up.Security.Fingerprint = "example.com", "chrome"
		}
		out, err := OutboundFor(up, "proxy")
		if err != nil {
			t.Fatal(err)
		}
		client, _ := json.Marshal(map[string]any{"outbounds": []any{out}})
		check("client-"+in.Tag, client)
	}
}
