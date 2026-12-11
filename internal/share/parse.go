package share

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"frostbite/internal/spec"
)

// ParseLink reads a share link back into an upstream, so a pasted link can be used as a chain target.
func ParseLink(raw string) (spec.Upstream, error) {
	raw = strings.TrimSpace(raw)
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return spec.Upstream{}, fmt.Errorf("not a share link")
	}

	switch strings.ToLower(scheme) {
	case "vmess":
		// the URL form has an @ that base64 never does
		if !strings.Contains(raw, "@") {
			return parseVMess(raw)
		}
	case "ss":
		return parseSS(raw)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return spec.Upstream{}, fmt.Errorf("bad link: %w", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return spec.Upstream{}, fmt.Errorf("link has no valid port")
	}
	q := u.Query()
	up := spec.Upstream{Name: u.Fragment, Address: u.Hostname(), Port: port}
	pass, _ := u.User.Password()

	switch strings.ToLower(scheme) {
	case "vmess":
		up.Protocol, up.UUID = spec.ProtoVMess, u.User.Username()
		readStream(&up, q)
		up.Options.Mux = readMux(q)
	case "vless":
		up.Protocol, up.UUID = spec.ProtoVLESS, u.User.Username()
		up.Options.Flow = q.Get("flow")
		if e := q.Get("encryption"); e != "none" {
			up.Options.Encryption = e
		}
		readStream(&up, q)
		up.Options.Mux = readMux(q)
	case "trojan":
		up.Protocol, up.Password = spec.ProtoTrojan, u.User.Username()
		readStream(&up, q)
		up.Options.Mux = readMux(q)
	case "hysteria2", "hy2":
		up.Protocol, up.Password = spec.ProtoHysteria2, u.User.Username()
		if pass != "" {
			up.Password += ":" + pass
		}
		up.Security = quicTLS(q)
		up.Options.Obfs, up.Options.ObfsPass, up.Options.Ports = q.Get("obfs"), q.Get("obfs-password"), q.Get("mport")
		up.Options.UpMbps, _ = strconv.Atoi(q.Get("upmbps"))
		up.Options.DownMbps, _ = strconv.Atoi(q.Get("downmbps"))
		up.Options.HopInterval, up.Security.PinnedCert = q.Get("hop_interval"), q.Get("pinSHA256")
		if s := q.Get("mportHopInt"); s != "" && up.Options.HopInterval == "" {
			up.Options.HopInterval = s + "s"
		}
	case "tuic":
		up.Protocol, up.UUID, up.Password = spec.ProtoTUIC, u.User.Username(), pass
		up.Security = quicTLS(q)
		up.Options.CongestCtl = q.Get("congestion_control")
		up.Security.PinnedCert = q.Get("pcs")
		if m := q.Get("udp_relay_mode"); m != "native" {
			up.Options.UDPRelay = m
		}
		up.Options.ZeroRTT = isTrue(q.Get("zero_rtt_handshake")) || isTrue(q.Get("reduce_rtt"))
		up.Options.Heartbeat = q.Get("heartbeat")
	case "anytls":
		up.Protocol, up.Password = spec.ProtoAnyTLS, u.User.Username()
		up.Security = quicTLS(q)
		up.Security.Fingerprint, up.Security.PinnedCert = q.Get("fp"), cmp.Or(q.Get("pcs"), q.Get("hpkp"))
		if q.Get("security") == "reality" {
			up.Security.Type = spec.SecurityReality
			up.Security.Reality = &spec.Reality{ServerNames: []string{q.Get("sni")}, PublicKey: q.Get("pbk"), ShortIDs: []string{q.Get("sid")}}
			up.Security.SNI = ""
		}
		up.Options.IdleCheck, up.Options.IdleTimeout = q.Get("idle_session_check_interval"), q.Get("idle_session_timeout")
		up.Options.MinIdle, _ = strconv.Atoi(q.Get("min_idle_session"))
		up.Options.Fragment = readFragment(q)
	case "naive+https", "naive+quic":
		up.Options.NaiveQUIC = strings.HasSuffix(strings.ToLower(scheme), "quic")
		up.Options.NaiveConc, _ = strconv.Atoi(q.Get("insecure-concurrency"))
		for _, line := range strings.Split(q.Get("extra-headers"), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				if up.Options.NaiveExtra == nil {
					up.Options.NaiveExtra = map[string]string{}
				}
				up.Options.NaiveExtra[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		up.Protocol, up.Username, up.Password = spec.ProtoNaive, u.User.Username(), pass
		up.Security = spec.Security{Type: spec.SecurityTLS, SNI: q.Get("sni")}
		up.Options.Fragment = readFragment(q)
	case "socks", "socks5":
		up.Protocol = spec.ProtoSOCKS
		up.Username, up.Password = decodeUserinfo(u.User.Username(), pass)
	case "http", "https":
		up.Protocol, up.Username, up.Password = spec.ProtoHTTP, u.User.Username(), pass
		up.Security.Type = spec.SecurityNone
		if scheme == "https" {
			up.Security = quicTLS(q)
			up.Security.Fingerprint, up.Security.PinnedCert = q.Get("fp"), q.Get("pcs")
		}
	default:
		return spec.Upstream{}, fmt.Errorf("unsupported link scheme %q", scheme)
	}
	if up.Name == "" {
		up.Name = up.Address
	}
	return up, nil
}

// readStream fills transport and security from a vless or trojan style query.
func readStream(up *spec.Upstream, q url.Values) {
	typ := q.Get("type")
	if typ == "" {
		typ = spec.TransportTCP
	}
	up.Transport = spec.Transport{
		Type: typ, Host: q.Get("host"), ServiceName: q.Get("serviceName"), Mode: q.Get("mode"), KCPSeed: q.Get("seed"),
		Headers: readHeaders(q.Get("headers")),
	}
	up.Transport.Path, up.Transport.EarlyData = splitEarlyData(q.Get("path"))
	if x := q.Get("extra"); x != "" && json.Valid([]byte(x)) {
		up.Transport.XHTTP = &spec.XHTTP{Extra: json.RawMessage(x)}
	}
	if fm := q.Get("fm"); fm != "" && json.Valid([]byte(fm)) {
		up.Transport.FinalMask = json.RawMessage(fm)
	}
	if h := q.Get("headerType"); typ == spec.TransportKCP && h != "" && h != "none" {
		up.Transport.KCP = &spec.KCP{Header: h}
	}
	if typ == spec.TransportGRPC && (q.Get("authority") != "" || q.Get("mode") == "multi") {
		up.Transport.GRPC = &spec.GRPC{Authority: q.Get("authority"), MultiMode: q.Get("mode") == "multi"}
		up.Transport.Mode = ""
	}
	if ed, err := strconv.Atoi(q.Get("ed")); err == nil && ed > 0 {
		up.Transport.EarlyData = ed
	}
	up.Security = spec.Security{
		Type: q.Get("security"), SNI: q.Get("sni"), Fingerprint: q.Get("fp"), Insecure: isInsecure(q), ECHConfig: q.Get("ech"),
		PinnedCert: q.Get("pcs"), VerifyName: q.Get("vcn"),
	}
	if a := q.Get("alpn"); a != "" {
		up.Security.ALPN = strings.Split(a, ",")
	}
	if typ == spec.TransportTCP && q.Get("headerType") == "http" {
		up.Transport.TCPHeader = spec.NewHTTPDisguise(q.Get("host"), q.Get("path"))
		up.Transport.Host, up.Transport.Path = "", ""
	}
	if typ == spec.TransportWS {
		up.Transport.Heartbeat, _ = strconv.Atoi(q.Get("heartbeat_period"))
	}
	if k := up.Transport.KCP; typ == spec.TransportKCP {
		mtu, _ := strconv.Atoi(q.Get("mtu"))
		tti, _ := strconv.Atoi(q.Get("tti"))
		if mtu > 0 || tti > 0 {
			if k == nil {
				k = &spec.KCP{}
				up.Transport.KCP = k
			}
			k.MTU, k.TTI = mtu, tti
		}
	}
	if up.Security.Type == "" {
		up.Security.Type = spec.SecurityNone
	}
	up.Options.Fragment = readFragment(q)
	if up.Security.Type == spec.SecurityReality {
		up.Security.Reality = &spec.Reality{
			ServerNames: []string{q.Get("sni")}, PublicKey: q.Get("pbk"), ShortIDs: []string{q.Get("sid")}, SpiderX: q.Get("spx"), Mldsa65Verify: q.Get("pqv"),
		}
	}
}

// quicTLS reads the TLS settings of a link that always runs over TLS.
func quicTLS(q url.Values) spec.Security {
	s := spec.Security{Type: spec.SecurityTLS, SNI: q.Get("sni"), Insecure: isInsecure(q), ECHConfig: q.Get("ech")}
	if a := q.Get("alpn"); a != "" {
		s.ALPN = strings.Split(a, ",")
	}
	return s
}

// isInsecure reads every name clients use for skipping the certificate check.
func isInsecure(q url.Values) bool {
	return isTrue(q.Get("allowInsecure")) || isTrue(q.Get("insecure")) || isTrue(q.Get("allow_insecure"))
}

func isTrue(v string) bool { return v == "1" || strings.EqualFold(v, "true") }

// readMux reads the Throne (mux=true, mux_*) and Hiddify (muxtype, mux*) forms.
func readMux(q url.Values) *spec.Mux {
	proto := cmp.Or(q.Get("mux_protocol"), q.Get("muxtype"))
	if !isTrue(q.Get("mux")) && q.Get("muxtype") == "" {
		return nil
	}
	m := &spec.Mux{Enabled: true, Protocol: proto, Padding: isTrue(q.Get("mux_padding")) || isTrue(q.Get("muxpad"))}
	m.Concurrency, _ = strconv.Atoi(cmp.Or(q.Get("mux_max_streams"), q.Get("muxsmax")))
	m.XUDP, _ = strconv.Atoi(q.Get("mux_xudp_concurrency"))
	m.XUDP443 = q.Get("mux_xudp_proxy_udp443")
	return m
}

// readFragment reads Hiddify's fragment=packets,length,interval or Throne's bare tls_fragment=true.
func readFragment(q url.Values) *spec.Frag {
	if f := q.Get("fragment"); f != "" {
		parts := strings.Split(f, ",")
		if len(parts) == 3 {
			// some links put the packets first
			if parts[0] == "tlshello" {
				parts = []string{parts[1], parts[2], parts[0]}
			}
			return &spec.Frag{Enabled: true, Length: parts[0], Interval: parts[1], Packets: parts[2]}
		}
		return &spec.Frag{Enabled: true}
	}
	if isTrue(q.Get("tls_fragment")) {
		return &spec.Frag{Enabled: true}
	}
	return nil
}

// readHeaders reads name|value|name|value.
func readHeaders(v string) map[string]string {
	parts := strings.Split(v, "|")
	if v == "" || len(parts)%2 != 0 {
		return nil
	}
	out := map[string]string{}
	for i := 0; i < len(parts); i += 2 {
		out[parts[i]] = parts[i+1]
	}
	return out
}

// splitEarlyData takes ed=N off a websocket path.
func splitEarlyData(path string) (string, int) {
	base, query, ok := strings.Cut(path, "?")
	if !ok {
		return path, 0
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return path, 0
	}
	ed, err := strconv.Atoi(q.Get("ed"))
	if err != nil {
		return path, 0
	}
	q.Del("ed")
	if len(q) > 0 {
		base += "?" + q.Encode()
	}
	return base, ed
}

// parseVMess reads the base64 json vmess form.
func parseVMess(raw string) (spec.Upstream, error) {
	body := strings.TrimPrefix(raw, "vmess://")
	data, err := decodeB64(body)
	if err != nil {
		return spec.Upstream{}, fmt.Errorf("vmess link is not base64: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return spec.Upstream{}, fmt.Errorf("vmess link is not json: %w", err)
	}
	str := func(k string) string { return fmt.Sprint(valueOr(doc[k], "")) }
	port, _ := strconv.Atoi(str("port"))

	up := spec.Upstream{
		Name: str("ps"), Protocol: spec.ProtoVMess, Address: str("add"), Port: port, UUID: str("id"),
		Transport: spec.Transport{Type: str("net"), Host: str("host")},
		Security:  spec.Security{Type: spec.SecurityNone, SNI: str("sni"), Fingerprint: str("fp")},
	}
	if up.Transport.Type == "" {
		up.Transport.Type = spec.TransportTCP
	}
	up.Transport.Path = str("path")
	switch up.Transport.Type {
	case spec.TransportGRPC:
		up.Transport.ServiceName, up.Transport.Path = up.Transport.Path, ""
	case spec.TransportKCP:
		up.Transport.KCPSeed, up.Transport.Path = up.Transport.Path, ""
	default:
		up.Transport.Path, up.Transport.EarlyData = splitEarlyData(up.Transport.Path)
	}
	if str("tls") == "tls" {
		up.Security.Type = spec.SecurityTLS
	}
	up.Security.Insecure = isTrue(str("insecure"))
	up.Security.PinnedCert, up.Security.VerifyName = str("pcs"), str("vcn")
	switch kind := str("type"); {
	case up.Transport.Type == spec.TransportTCP && kind == "http":
		up.Transport.TCPHeader = spec.NewHTTPDisguise(up.Transport.Host, up.Transport.Path)
		up.Transport.Host, up.Transport.Path = "", ""
	case up.Transport.Type == spec.TransportKCP && kind != "" && kind != "none":
		up.Transport.KCP = &spec.KCP{Header: kind}
	case up.Transport.Type == spec.TransportGRPC && kind == "multi":
		up.Transport.GRPC = &spec.GRPC{MultiMode: true}
	case up.Transport.Type == spec.TransportXHTTP:
		up.Transport.Mode = kind
		if x, err := json.Marshal(doc["extra"]); err == nil && doc["extra"] != nil {
			up.Transport.XHTTP = &spec.XHTTP{Extra: x}
		}
	}
	if a := str("alpn"); a != "" {
		up.Security.ALPN = strings.Split(a, ",")
	}
	if extra, err := url.ParseQuery(str("throneExtra")); err == nil && len(extra) > 0 {
		up.Transport.Headers = readHeaders(extra.Get("headers"))
		up.Options.Mux = readMux(extra)
		up.Options.Fragment = readFragment(extra)
	}
	return up, nil
}

// parseSS reads both SIP002 and the legacy fully-encoded shadowsocks forms.
func parseSS(raw string) (spec.Upstream, error) {
	body := strings.TrimPrefix(raw, "ss://")
	body, frag, _ := strings.Cut(body, "#")
	name, _ := url.PathUnescape(frag)

	if !strings.Contains(body, "@") {
		data, err := decodeB64(body)
		if err != nil {
			return spec.Upstream{}, fmt.Errorf("ss link is not base64: %w", err)
		}
		body = string(data)
	}
	userinfo, hostport, ok := strings.Cut(body, "@")
	if !ok {
		return spec.Upstream{}, fmt.Errorf("ss link has no server")
	}
	hostport, rawQuery, _ := strings.Cut(hostport, "?")

	if !strings.Contains(userinfo, ":") {
		data, err := decodeB64(userinfo)
		if err != nil {
			return spec.Upstream{}, fmt.Errorf("ss credentials are not base64: %w", err)
		}
		userinfo = string(data)
	} else if dec, err := url.PathUnescape(userinfo); err == nil {
		userinfo = dec
	}
	method, pass, ok := strings.Cut(userinfo, ":")
	if !ok {
		return spec.Upstream{}, fmt.Errorf("ss credentials need method:password")
	}

	u, err := url.Parse("//" + hostport)
	if err != nil {
		return spec.Upstream{}, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return spec.Upstream{}, fmt.Errorf("ss link has no valid port")
	}
	if name == "" {
		name = u.Hostname()
	}
	q, _ := url.ParseQuery(rawQuery)
	return spec.Upstream{
		Name: name, Protocol: spec.ProtoShadowsocks, Address: u.Hostname(), Port: port, Password: pass,
		Options: spec.Options{Method: method, Mux: readMux(q), UoT: isTrue(q.Get("uot"))},
	}, nil
}

// decodeUserinfo reads socks credentials that may be base64 encoded user:pass.
func decodeUserinfo(user, pass string) (string, string) {
	if pass != "" {
		return user, pass
	}
	if data, err := decodeB64(user); err == nil {
		if a, b, ok := strings.Cut(string(data), ":"); ok {
			return a, b
		}
	}
	return user, pass
}

// decodeB64 accepts every base64 flavour share links show up in.
func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if data, err := enc.DecodeString(s); err == nil {
			return data, nil
		}
	}
	return nil, fmt.Errorf("invalid base64")
}

// valueOr returns v unless it is nil.
func valueOr(v any, def any) any {
	if v == nil {
		return def
	}
	return v
}
