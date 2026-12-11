package xray

import (
	"cmp"
	"encoding/json"
	"maps"
	"reflect"

	"frostbite/internal/spec"
)

// set adds a value to m only when it is not the zero value.
func set(m map[string]any, key string, v any) {
	if r := reflect.ValueOf(v); r.IsValid() && !r.IsZero() && (r.Kind() != reflect.Slice || r.Len() > 0) {
		m[key] = v
	}
}

// XHTTPExtra renders the XHTTP settings beyond path, host and mode. server picks which side's own knobs go in.
// Subscriptions carry the client form, so both ends agree on padding and placement.
func XHTTPExtra(t spec.Transport, server bool) map[string]any {
	m := map[string]any{}
	x := t.XHTTP
	if t.Type != spec.TransportXHTTP || x == nil {
		return m
	}
	set(m, "xPaddingBytes", x.PaddingBytes)
	set(m, "xPaddingObfsMode", x.PaddingObfs)
	set(m, "xPaddingKey", x.PaddingKey)
	set(m, "xPaddingHeader", x.PaddingHeader)
	set(m, "xPaddingPlacement", x.PaddingPlacement)
	set(m, "xPaddingMethod", x.PaddingMethod)
	set(m, "uplinkHTTPMethod", x.UplinkMethod)
	set(m, "sessionPlacement", x.SessionPlacement)
	set(m, "sessionKey", x.SessionKey)
	set(m, "seqPlacement", x.SeqPlacement)
	set(m, "seqKey", x.SeqKey)
	set(m, "uplinkDataPlacement", x.DataPlacement)
	set(m, "uplinkDataKey", x.DataKey)
	set(m, "uplinkChunkSize", x.ChunkSize)
	set(m, "scMaxEachPostBytes", x.MaxPostBytes)
	if server {
		set(m, "noSSEHeader", x.NoSSEHeader)
		set(m, "scMaxBufferedPosts", x.MaxBufferedPosts)
		set(m, "scStreamUpServerSecs", x.StreamUpSecs)
		set(m, "serverMaxHeaderBytes", x.MaxHeaderBytes)
	} else {
		set(m, "noGRPCHeader", x.NoGRPCHeader)
		set(m, "scMinPostsIntervalMs", x.MinPostInterval)
		set(m, "downloadSettings", x.DownloadSettings)
		if q := x.XMUX; q != nil {
			xm := map[string]any{}
			set(xm, "maxConcurrency", q.MaxConcurrency)
			set(xm, "maxConnections", q.MaxConnections)
			set(xm, "cMaxReuseTimes", q.ReuseTimes)
			set(xm, "hMaxRequestTimes", q.RequestTimes)
			set(xm, "hMaxReusableSecs", q.ReusableSecs)
			set(xm, "hKeepAlivePeriod", q.KeepAlive)
			set(m, "xmux", xm)
		}
	}
	var extra map[string]any
	if json.Unmarshal(x.Extra, &extra) == nil {
		maps.Copy(m, extra)
	}
	return m
}

// grpcSettings renders the gRPC transport.
func grpcSettings(t spec.Transport) map[string]any {
	m := map[string]any{"serviceName": t.ServiceName}
	if g := t.GRPC; g != nil {
		set(m, "authority", g.Authority)
		set(m, "multiMode", g.MultiMode)
		set(m, "idle_timeout", g.IdleTimeout)
		set(m, "health_check_timeout", g.HealthCheckTimeout)
		set(m, "permit_without_stream", g.PermitWithoutStream)
		set(m, "initial_windows_size", g.InitialWindows)
		set(m, "user_agent", g.UserAgent)
	}
	return m
}

// kcpSettings renders mKCP tuning. The seed and disguise live in finalmask.
func kcpSettings(k *spec.KCP) map[string]any {
	m := map[string]any{}
	if k == nil {
		return m
	}
	set(m, "mtu", k.MTU)
	set(m, "tti", k.TTI)
	set(m, "uplinkCapacity", k.Up)
	set(m, "downlinkCapacity", k.Down)
	set(m, "congestion", k.Congestion)
	set(m, "readBufferSize", k.ReadBuffer)
	set(m, "writeBufferSize", k.WriteBuffer)
	return m
}

// finalMask is the hand written finalmask, else the one mKCP's seed and disguise need, else nil.
func finalMask(t spec.Transport) any {
	if len(t.FinalMask) > 0 && string(t.FinalMask) != "null" {
		return t.FinalMask
	}
	if t.Type != spec.TransportKCP {
		return nil
	}
	var udp []any
	if t.KCP != nil && t.KCP.Header != "" {
		udp = append(udp, map[string]any{"type": "header-" + t.KCP.Header})
	}
	if t.KCPSeed != "" {
		udp = append(udp, map[string]any{"type": "mkcp-aes128gcm", "settings": map[string]any{"password": t.KCPSeed}})
	} else {
		udp = append(udp, map[string]any{"type": "mkcp-original"})
	}
	return map[string]any{"udp": udp}
}

// sockopt renders the listening socket options.
func sockopt(s *spec.Sockopt) map[string]any {
	m := map[string]any{}
	if s == nil {
		return m
	}
	set(m, "tcpFastOpen", s.TCPFastOpen)
	set(m, "tcpMptcp", s.MPTCP)
	set(m, "tcpCongestion", s.Congestion)
	set(m, "tcpKeepAliveInterval", s.KeepAliveInterval)
	set(m, "tcpKeepAliveIdle", s.KeepAliveIdle)
	set(m, "tcpUserTimeout", s.UserTimeout)
	set(m, "tcpMaxSeg", s.MaxSeg)
	set(m, "tcpWindowClamp", s.WindowClamp)
	set(m, "mark", s.Mark)
	set(m, "interface", s.Interface)
	set(m, "v6only", s.V6Only)
	set(m, "trustedXForwardedFor", s.TrustedXFF)
	set(m, "customSockopt", s.Custom)
	return m
}

// mux renders client side Mux.Cool.
func mux(m spec.Mux) map[string]any {
	out := map[string]any{"enabled": true, "concurrency": cmp.Or(m.Concurrency, 8)}
	set(out, "xudpConcurrency", m.XUDP)
	set(out, "xudpProxyUDP443", m.XUDP443)
	return out
}
