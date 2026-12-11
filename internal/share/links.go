package share

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"frostbite/internal/core/xray"
	"frostbite/internal/spec"
)

// escape encodes a userinfo part. Clients read a + there literally, so spaces cannot be written as one.
func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// wireGuardKeepalive is the interval, in seconds, WireGuard clients are told to use.
const wireGuardKeepalive = 25

// Link renders an upstream as a share link most clients can import.
func Link(u spec.Upstream) (string, error) {
	if u.RawLink != "" {
		return u.RawLink, nil
	}
	name := url.PathEscape(u.Name)
	hostport := fmt.Sprintf("%s:%d", bracket(u.Address), u.Port)

	switch u.Protocol {
	case spec.ProtoVLESS:
		q := streamQuery(u)
		q.Set("encryption", cmp.Or(u.Options.Encryption, "none"))
		setIf(q, "flow", u.Options.Flow)
		muxQuery(q, u.Options.Mux)
		return fmt.Sprintf("vless://%s@%s?%s#%s", u.UUID, hostport, q.Encode(), name), nil
	case spec.ProtoVMess:
		return vmessLink(u), nil
	case spec.ProtoTrojan:
		q := streamQuery(u)
		muxQuery(q, u.Options.Mux)
		return fmt.Sprintf("trojan://%s@%s?%s#%s", escape(u.Password), hostport, q.Encode(), name), nil
	case spec.ProtoShadowsocks:
		cred := base64.RawURLEncoding.EncodeToString([]byte(u.Options.Method + ":" + u.Password))
		// SIP022 wants 2022 credentials percent encoded rather than base64
		if strings.HasPrefix(u.Options.Method, "2022-") {
			cred = u.Options.Method + ":" + escape(u.Password)
		}
		q := url.Values{}
		if u.Options.UoT {
			q.Set("uot", "1")
		}
		muxQuery(q, u.Options.Mux)
		return fmt.Sprintf("ss://%s@%s%s#%s", cred, hostport, withQuery(q), name), nil
	case spec.ProtoHysteria2:
		q := url.Values{}
		setIf(q, "sni", u.Security.SNI)
		if u.Security.Insecure {
			q.Set("insecure", "1")
		}
		setIf(q, "ech", u.Security.ECHConfig)
		setIf(q, "obfs", u.Options.Obfs)
		setIf(q, "obfs-password", u.Options.ObfsPass)
		setIf(q, "mport", strings.ReplaceAll(u.Options.Ports, ":", "-"))
		setInt(q, "upmbps", u.Options.UpMbps)
		setInt(q, "downmbps", u.Options.DownMbps)
		setIf(q, "hop_interval", u.Options.HopInterval)
		// Happ takes the same interval in seconds
		setInt(q, "mportHopInt", seconds(u.Options.HopInterval))
		setIf(q, "pinSHA256", u.Security.PinnedCert)
		if len(u.Security.ALPN) > 0 {
			q.Set("alpn", strings.Join(u.Security.ALPN, ","))
		}
		return fmt.Sprintf("hysteria2://%s@%s?%s#%s", escape(u.Password), hostport, q.Encode(), name), nil
	case spec.ProtoTUIC:
		q := url.Values{}
		setIf(q, "sni", u.Security.SNI)
		alpn := "h3"
		if len(u.Security.ALPN) > 0 {
			alpn = strings.Join(u.Security.ALPN, ",")
		}
		q.Set("alpn", alpn)
		q.Set("udp_relay_mode", cmp.Or(u.Options.UDPRelay, "native"))
		setIf(q, "pcs", u.Security.PinnedCert)
		setIf(q, "congestion_control", u.Options.CongestCtl)
		if u.Options.ZeroRTT {
			q.Set("zero_rtt_handshake", "true")
			q.Set("reduce_rtt", "1")
		}
		setIf(q, "heartbeat", u.Options.Heartbeat)
		setIf(q, "ech", u.Security.ECHConfig)
		if u.Security.Insecure {
			q.Set("allow_insecure", "1")
			q.Set("insecure", "1")
		}
		return fmt.Sprintf("tuic://%s:%s@%s?%s#%s", u.UUID, escape(u.Password), hostport, q.Encode(), name), nil
	case spec.ProtoAnyTLS:
		q := url.Values{}
		setIf(q, "sni", u.Security.SNI)
		if u.Security.Insecure {
			q.Set("insecure", "1")
		}
		setIf(q, "fp", u.Security.Fingerprint)
		if len(u.Security.ALPN) > 0 {
			q.Set("alpn", strings.Join(u.Security.ALPN, ","))
		}
		setIf(q, "ech", u.Security.ECHConfig)
		setIf(q, "pcs", u.Security.PinnedCert)
		// mihomo reads the pin under this name, and takes one
		pin, _, _ := strings.Cut(u.Security.PinnedCert, ",")
		setIf(q, "hpkp", pin)
		if r := u.Security.Reality; u.Security.Type == spec.SecurityReality && r != nil {
			q.Set("security", "reality")
			q.Set("pbk", r.PublicKey)
			q.Set("fp", cmp.Or(u.Security.Fingerprint, "chrome"))
			if len(r.ServerNames) > 0 {
				q.Set("sni", r.ServerNames[0])
			}
			if len(r.ShortIDs) > 0 {
				q.Set("sid", r.ShortIDs[0])
			}
		}
		setIf(q, "idle_session_check_interval", u.Options.IdleCheck)
		setIf(q, "idle_session_timeout", u.Options.IdleTimeout)
		setInt(q, "min_idle_session", u.Options.MinIdle)
		fragmentQuery(q, u.Options.Fragment)
		return fmt.Sprintf("anytls://%s@%s?%s#%s", escape(u.Password), hostport, q.Encode(), name), nil
	case spec.ProtoNaive:
		// uot and sni are the parameters Throne and NekoBox read, UDP over TCP is answered by sing-box and the naive daemon
		q := url.Values{"uot": {"1"}}
		setIf(q, "sni", u.Security.SNI)
		setInt(q, "insecure-concurrency", u.Options.NaiveConc)
		setIf(q, "extra-headers", headerLines(u.Options.NaiveExtra))
		fragmentQuery(q, u.Options.Fragment)
		scheme := "naive+https"
		if u.Options.NaiveQUIC {
			scheme = "naive+quic"
		}
		return fmt.Sprintf("%s://%s:%s@%s?%s#%s", scheme, escape(u.Username), escape(u.Password), hostport, q.Encode(), name), nil
	case spec.ProtoMTProto:
		secret := u.Password
		if u.Options.MTMode == "padded" {
			secret = "dd" + secret
		} else {
			secret = "ee" + secret + hex.EncodeToString([]byte(u.Options.MTDomain))
		}
		q := url.Values{"server": {u.Address}, "port": {strconv.Itoa(u.Port)}, "secret": {secret}}
		return "tg://proxy?" + q.Encode(), nil
	case spec.ProtoTurnable:
		return turnableLink(u)
	case spec.ProtoWireGuard:
		q := url.Values{}
		q.Set("publickey", u.Options.WGPublic)
		q.Set("address", u.Options.WGAddress+"/32")
		setInt(q, "mtu", u.Options.WGMTU)
		setInt(q, "keepalive", wireGuardKeepalive)
		setIf(q, "dns", u.Options.WGDNS)
		return fmt.Sprintf("wireguard://%s@%s?%s#%s", escape(u.Password), hostport, q.Encode(), name), nil
	case spec.ProtoSOCKS, spec.ProtoMixed:
		if u.Username == "" {
			return fmt.Sprintf("socks://%s#%s", hostport, name), nil
		}
		cred := base64.RawURLEncoding.EncodeToString([]byte(u.Username + ":" + u.Password))
		return fmt.Sprintf("socks://%s@%s#%s", cred, hostport, name), nil
	case spec.ProtoHTTP:
		scheme := "http"
		if u.Security.Type == spec.SecurityTLS {
			scheme = "https"
		}
		auth := ""
		if u.Username != "" {
			auth = url.UserPassword(u.Username, u.Password).String() + "@"
		}
		q := url.Values{}
		if scheme == "https" {
			setIf(q, "sni", u.Security.SNI)
			setIf(q, "fp", u.Security.Fingerprint)
			setIf(q, "pcs", u.Security.PinnedCert)
			if len(u.Security.ALPN) > 0 {
				q.Set("alpn", strings.Join(u.Security.ALPN, ","))
			}
			if u.Security.Insecure {
				q.Set("insecure", "1")
			}
		}
		return fmt.Sprintf("%s://%s%s%s#%s", scheme, auth, hostport, withQuery(q), name), nil
	}
	return "", fmt.Errorf("protocol %s has no share link format", u.Protocol)
}

// streamQuery encodes transport and security the way vless and trojan links do.
func streamQuery(u spec.Upstream) url.Values {
	q := url.Values{}
	t, s := u.Transport, u.Security

	typ := t.Type
	if typ == "" {
		typ = spec.TransportTCP
	}
	q.Set("type", typ)
	setIf(q, "path", earlyDataPath(t))
	setIf(q, "host", t.Host)
	setIf(q, "headers", headerList(t))
	setIf(q, "serviceName", t.ServiceName)
	setIf(q, "mode", t.Mode)
	setIf(q, "seed", t.KCPSeed)
	if host, path, ok := t.HTTPDisguise(); ok {
		q.Set("headerType", "http")
		setIf(q, "host", host)
		setIf(q, "path", path)
	}
	if t.Type == spec.TransportWS {
		setInt(q, "heartbeat_period", t.Heartbeat)
		setInt(q, "ed", t.EarlyData)
	}
	setIf(q, "extra", xhttpExtra(t))
	setIf(q, "fm", string(t.FinalMask))
	if k := t.KCP; k != nil && typ == spec.TransportKCP {
		setIf(q, "headerType", k.Header)
		setInt(q, "mtu", k.MTU)
		setInt(q, "tti", k.TTI)
	}
	if g := t.GRPC; g != nil && typ == spec.TransportGRPC {
		setIf(q, "authority", g.Authority)
		if g.MultiMode {
			q.Set("mode", "multi")
		}
	}

	sec := s.Type
	if sec == "" {
		sec = spec.SecurityNone
	}
	q.Set("security", sec)
	setIf(q, "fp", s.Fingerprint)
	if len(s.ALPN) > 0 {
		q.Set("alpn", strings.Join(s.ALPN, ","))
	}
	if s.Insecure {
		q.Set("allowInsecure", "1")
		q.Set("insecure", "1")
	}
	if sec == spec.SecurityTLS || sec == spec.SecurityReality {
		fragmentQuery(q, u.Options.Fragment)
	}
	switch sec {
	case spec.SecurityTLS:
		setIf(q, "sni", s.SNI)
		setIf(q, "ech", s.ECHConfig)
		setIf(q, "pcs", s.PinnedCert)
		setIf(q, "vcn", s.VerifyName)
	case spec.SecurityReality:
		if r := s.Reality; r != nil {
			if len(r.ServerNames) > 0 {
				q.Set("sni", r.ServerNames[0])
			}
			q.Set("pbk", r.PublicKey)
			if len(r.ShortIDs) > 0 {
				q.Set("sid", r.ShortIDs[0])
			}
			setIf(q, "spx", r.SpiderX)
			setIf(q, "pqv", r.Mldsa65Verify)
		}
		if s.Fingerprint == "" {
			q.Set("fp", "chrome")
		}
	}
	return q
}

// xhttpExtra is the XHTTP settings as the extra JSON Xray clients read from links, or empty.
func xhttpExtra(t spec.Transport) string {
	m := xray.XHTTPExtra(t, false)
	if len(m) == 0 {
		return ""
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

// headerLines writes headers the way NaiveProxy's extra-headers takes them.
func headerLines(h map[string]string) string {
	lines := make([]string, 0, len(h))
	for _, k := range slices.Sorted(maps.Keys(h)) {
		lines = append(lines, k+": "+h[k])
	}
	return strings.Join(lines, "\r\n")
}

// vmessLink renders the base64 json form v2rayN introduced.
func vmessLink(u spec.Upstream) string {
	t, s := u.Transport, u.Security
	// the base64 form has no field for a REALITY key, so those links take the URL form
	if s.Type == spec.SecurityReality {
		q := streamQuery(u)
		q.Set("encryption", "auto")
		muxQuery(q, u.Options.Mux)
		return fmt.Sprintf("vmess://%s@%s:%d?%s#%s", u.UUID, bracket(u.Address), u.Port, q.Encode(), url.PathEscape(u.Name))
	}
	net := t.Type
	if net == "" {
		net = spec.TransportTCP
	}
	tls := ""
	if s.Type == spec.SecurityTLS {
		tls = "tls"
	}
	doc := map[string]any{
		"v": "2", "ps": u.Name, "add": u.Address, "port": strconv.Itoa(u.Port), "id": u.UUID, "aid": "0", "scy": "auto",
		"net": net, "type": "none", "host": t.Host, "path": pathOrService(t), "tls": tls, "sni": s.SNI,
		"alpn": strings.Join(s.ALPN, ","), "fp": s.Fingerprint,
	}
	if s.Insecure {
		doc["insecure"] = "1"
	}
	if host, path, ok := t.HTTPDisguise(); ok {
		doc["type"], doc["host"], doc["path"] = "http", host, path
	}
	if k := t.KCP; k != nil && t.Type == spec.TransportKCP && k.Header != "" {
		doc["type"] = k.Header
	}
	if g := t.GRPC; g != nil && t.Type == spec.TransportGRPC && g.MultiMode {
		doc["type"] = "multi"
	}
	if s.PinnedCert != "" {
		doc["pcs"] = s.PinnedCert
	}
	if s.VerifyName != "" {
		doc["vcn"] = s.VerifyName
	}
	if t.Type == spec.TransportXHTTP {
		doc["type"] = cmp.Or(t.Mode, "auto")
		if x := xhttpExtra(t); x != "" {
			doc["extra"] = json.RawMessage(x)
		}
	}
	// Throne reads what the v2rayN form has no field for from throneExtra.
	extra := url.Values{}
	setIf(extra, "headers", headerList(t))
	muxQuery(extra, u.Options.Mux)
	if s.Type == spec.SecurityTLS {
		fragmentQuery(extra, u.Options.Fragment)
		setIf(extra, "ech", s.ECHConfig)
	}
	if len(extra) > 0 {
		doc["throneExtra"] = extra.Encode()
	}
	raw, _ := json.Marshal(doc)
	return "vmess://" + base64.StdEncoding.EncodeToString(raw)
}

// pathOrService picks the field vmess links share between ws, grpc and kcp.
func pathOrService(t spec.Transport) string {
	switch t.Type {
	case spec.TransportGRPC:
		return t.ServiceName
	case spec.TransportKCP:
		return t.KCPSeed
	}
	return earlyDataPath(t)
}

// earlyDataPath is the websocket path with ?ed= for early data, the form Xray, sing-box clients and Hiddify read.
func earlyDataPath(t spec.Transport) string {
	if t.Type != spec.TransportWS || t.EarlyData <= 0 {
		return t.Path
	}
	path := t.Path
	if path == "" {
		path = "/"
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "ed=" + strconv.Itoa(t.EarlyData)
}

// headerList writes extra transport headers as name|value|name|value, the form Throne reads. Host has its own key.
func headerList(t spec.Transport) string {
	switch t.Type {
	case spec.TransportWS, spec.TransportHTTPUpgrade, spec.TransportXHTTP:
	default:
		return ""
	}
	names := make([]string, 0, len(t.Headers))
	for k := range t.Headers {
		if !strings.EqualFold(k, "Host") {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	parts := make([]string, 0, 2*len(names))
	for _, k := range names {
		parts = append(parts, k, t.Headers[k])
	}
	return strings.Join(parts, "|")
}

// muxQuery asks for multiplexing in the forms Throne (mux, mux_*) and Hiddify (muxtype, mux*) read. Off writes
// nothing, since Hiddify turns Xray mux on for any mux value.
func muxQuery(q url.Values, m *spec.Mux) {
	if m == nil || !m.Enabled {
		return
	}
	proto := m.Protocol
	if proto == "" {
		proto = "h2mux"
	}
	q.Set("mux", "true")
	q.Set("mux_protocol", proto)
	q.Set("muxtype", proto)
	setInt(q, "mux_max_streams", m.Concurrency)
	setInt(q, "muxsmax", m.Concurrency)
	// Throne's Xray profiles read these instead
	setInt(q, "mux_concurrency", m.Concurrency)
	setInt(q, "mux_xudp_concurrency", m.XUDP)
	setIf(q, "mux_xudp_proxy_udp443", m.XUDP443)
	if m.Padding {
		q.Set("mux_padding", "true")
		q.Set("muxpad", "true")
	}
}

// Fragment defaults, the values Xray documents.
const (
	fragmentPackets  = "tlshello"
	fragmentLength   = "100-200"
	fragmentInterval = "10-20"
)

// fragmentQuery asks for a split TLS hello in the forms Hiddify (fragment) and Throne (tls_fragment) read.
func fragmentQuery(q url.Values, f *spec.Frag) {
	if f == nil || !f.Enabled {
		return
	}
	q.Set("tls_fragment", "true")
	q.Set("fragment", strings.Join([]string{cmp.Or(f.Length, fragmentLength), cmp.Or(f.Interval, fragmentInterval), cmp.Or(f.Packets, fragmentPackets)}, ","))
}

// withQuery is ?query, or nothing for an empty one.
func withQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// setIf adds a query value only when it has one.
func setIf(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}

// setInt adds a positive number to a query.
func setInt(q url.Values, k string, v int) {
	if v > 0 {
		q.Set(k, strconv.Itoa(v))
	}
}

// bracket wraps ipv6 literals so they survive host:port joining.
func bracket(addr string) string {
	if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
		return "[" + addr + "]"
	}
	return addr
}

// WGQuick renders a WireGuard profile as a wg-quick config file.
func WGQuick(u spec.Upstream, dns string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\nAddress = %s/32\n", u.Password, u.Options.WGAddress)
	if dns != "" {
		fmt.Fprintf(&b, "DNS = %s\n", dns)
	}
	mtu := u.Options.WGMTU
	if mtu == 0 {
		mtu = 1420
	}
	fmt.Fprintf(&b, "MTU = %d\n\n[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n", mtu, u.Options.WGPublic, bracket(u.Address), u.Port)
	return b.String()
}
