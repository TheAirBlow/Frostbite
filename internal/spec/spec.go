// Package spec is the core-agnostic description of what a daemon should run.
package spec

import (
	"encoding/json"
	"strings"
)

// Protocols an inbound or upstream can speak.
const (
	ProtoVLESS       = "vless"
	ProtoVMess       = "vmess"
	ProtoTrojan      = "trojan"
	ProtoShadowsocks = "shadowsocks"
	ProtoHysteria2   = "hysteria2"
	ProtoTUIC        = "tuic"
	ProtoAnyTLS      = "anytls"
	ProtoNaive       = "naive"
	ProtoShadowTLS   = "shadowtls"
	ProtoSOCKS       = "socks"
	ProtoHTTP        = "http"
	ProtoMixed       = "mixed"
	ProtoForward     = "forward"
	ProtoWireGuard   = "wireguard"
	ProtoMTProto     = "mtproto"
	ProtoTurnable    = "turnable"
)

// Transport types.
const (
	TransportTCP         = "tcp"
	TransportWS          = "ws"
	TransportGRPC        = "grpc"
	TransportHTTPUpgrade = "httpupgrade"
	TransportXHTTP       = "xhttp"
	TransportKCP         = "kcp"
	TransportQUIC        = "quic"
)

// Security types.
const (
	SecurityNone    = "none"
	SecurityTLS     = "tls"
	SecurityReality = "reality"
)

// Daemon is the full desired state of one daemon.
type Daemon struct {
	Kind      string          `json:"kind"`
	Revision  int64           `json:"revision"`
	Log       Log             `json:"log"`
	DNS       DNS             `json:"dns"`
	Inbounds  []Inbound       `json:"inbounds"`
	Outbounds []Outbound      `json:"outbounds"`
	Rules     []Rule          `json:"rules"`
	Final     string          `json:"final"` // outbound tag used when no rule matches
	Edge      *Edge           `json:"edge,omitempty"`
	RawPatch  json.RawMessage `json:"raw_patch,omitempty"`
	Disabled  bool            `json:"disabled,omitempty"` // the panel turned the daemon off, so the core must stay down
}

// Edge describes a daemon that shares public ports between other daemons by looking at the TLS hello.
type Edge struct {
	Listen  []string    `json:"listen"`  // addresses to accept on, such as :443
	Routes  []EdgeRoute `json:"routes"`  // first match wins
	Default string      `json:"default"` // where unmatched traffic goes, empty drops it
}

// EdgeRoute sends connections for some server names to a local inbound.
type EdgeRoute struct {
	Name   string   `json:"name"`
	SNI    []string `json:"sni"`  // exact names or *.example.com
	ALPN   []string `json:"alpn"` // empty matches any
	Target string   `json:"target"`
	Proxy  bool     `json:"proxy"` // send a PROXY protocol header so the inbound sees the real client
}

// Log sets core log verbosity.
type Log struct {
	Level string `json:"level" ui:"label=Log level,options=debug|info|warning|error|none"`
}

// DNS is the resolver the core uses for its own lookups.
type DNS struct {
	Servers  []string `json:"servers" ui:"label=DNS servers,hint=Plain IPs, https:// or tls:// URLs"`
	Strategy string   `json:"strategy" ui:"label=Strategy,options=prefer_ipv4|prefer_ipv6|ipv4_only|ipv6_only,advanced"`
}

// User is one account on one inbound.
type User struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"` // stable stats label, never shown to clients
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Flow     string `json:"flow,omitempty"`

	Tunnel *TunnelGrant `json:"tunnel,omitempty"` // Turnable inbounds only
}

// Inbound is one listening endpoint.
type Inbound struct {
	Tag       string          `json:"tag"`
	Protocol  string          `json:"protocol"`
	Listen    string          `json:"listen"`
	Port      int             `json:"port"`
	Transport Transport       `json:"transport"`
	Security  Security        `json:"security"`
	Options   Options         `json:"options"`
	Sniffing  Sniffing        `json:"sniffing"`
	Forward   *Forward        `json:"forward,omitempty"`
	Users     []User          `json:"users"`
	RawPatch  json.RawMessage `json:"raw_patch,omitempty"`
}

// Forward makes an inbound blindly relay everything to another address.
type Forward struct {
	Address string `json:"address" ui:"label=Target address"`
	Port    int    `json:"port" ui:"label=Target port"`
	Network string `json:"network" ui:"label=Network,options=tcp|udp|tcp,udp"`
}

// Sniffing controls protocol sniffing on an inbound.
type Sniffing struct {
	Enabled      bool `json:"enabled" ui:"label=Sniff traffic"`
	RouteOnly    bool `json:"route_only" ui:"label=Route only,hint=The sniffed name only picks the route. The connection still goes to the address the client asked for.,show=core:xray|trojan,advanced"`
	DestOverride bool `json:"dest_override" ui:"label=Override destination,hint=Connect to the sniffed name instead of the address the client asked for.,show=core:trojan,advanced"`

	Protocols    []string `json:"protocols,omitempty" ui:"label=Sniffers,hint=http tls quic or fakedns. Empty means http, tls and quic.,show=core:xray,advanced"`
	Excluded     []string `json:"domains_excluded,omitempty" ui:"label=Excluded domains,show=core:xray,advanced"`
	MetadataOnly bool     `json:"metadata_only,omitempty" ui:"label=Metadata only,show=core:xray,advanced"`
}

// Transport describes the stream layer under the proxy protocol.
type Transport struct {
	Type        string            `json:"type" ui:"label=Transport,options=tcp|ws|grpc|httpupgrade|xhttp|kcp"`
	Path        string            `json:"path,omitempty" ui:"label=Path,show=type:ws|httpupgrade|xhttp"`
	Host        string            `json:"host,omitempty" ui:"label=Host header,show=type:ws|httpupgrade|xhttp,advanced"`
	ServiceName string            `json:"service_name,omitempty" ui:"label=gRPC service name,show=type:grpc"`
	Mode        string            `json:"mode,omitempty" ui:"label=XHTTP mode,options=auto|packet-up|stream-up|stream-one,show=type:xhttp,advanced"`
	Headers     map[string]string `json:"headers,omitempty" ui:"label=Extra headers,show=type:ws|httpupgrade|xhttp,advanced"`
	EarlyData   int               `json:"early_data,omitempty" ui:"label=Max early data,show=type:ws,advanced"`
	KCPSeed     string            `json:"kcp_seed,omitempty" ui:"label=mKCP seed,show=type:kcp,advanced"`

	// the settings below only reach Xray
	XHTTP     *XHTTP          `json:"xhttp,omitempty" ui:"show=type:xhttp;core:xray"`
	KCP       *KCP            `json:"kcp,omitempty" ui:"show=type:kcp;core:xray"`
	GRPC      *GRPC           `json:"grpc,omitempty" ui:"show=type:grpc;core:xray"`
	Heartbeat int             `json:"heartbeat,omitempty" ui:"label=Ping interval (s),show=type:ws;core:xray,advanced"`
	TCPHeader json.RawMessage `json:"tcp_header,omitempty" ui:"label=TCP header disguise,hint=Xray rawSettings.header object such as {\"type\": \"http\"},show=type:tcp;core:xray,advanced"`
	Sockopt   *Sockopt        `json:"sockopt,omitempty" ui:"show=core:xray,group=Socket options"`
	FinalMask json.RawMessage `json:"finalmask,omitempty" ui:"label=FinalMask,hint=Xray finalmask object with tcp, udp and quicParams. Clients get it too.,show=core:xray,advanced"`
}

// XHTTP holds the XHTTP knobs. Ranges are a number or from-to.
type XHTTP struct {
	PaddingBytes     string          `json:"padding_bytes,omitempty" ui:"label=Padding bytes,hint=100-1000 when empty,group=XHTTP padding"`
	PaddingObfs      bool            `json:"padding_obfs,omitempty" ui:"label=Obfuscate padding,hint=Move the padding where the settings below say,group=XHTTP padding"`
	PaddingKey       string          `json:"padding_key,omitempty" ui:"label=Padding key,hint=x_padding when empty,group=XHTTP padding"`
	PaddingHeader    string          `json:"padding_header,omitempty" ui:"label=Padding header,hint=X-Padding when empty,group=XHTTP padding"`
	PaddingPlacement string          `json:"padding_placement,omitempty" ui:"label=Padding placement,options=|queryInHeader|cookie|header|query,group=XHTTP padding"`
	PaddingMethod    string          `json:"padding_method,omitempty" ui:"label=Padding method,options=|repeat-x|tokenish,group=XHTTP padding"`
	UplinkMethod     string          `json:"uplink_method,omitempty" ui:"label=Uplink HTTP method,hint=POST when empty. GET only in packet-up mode.,group=XHTTP requests"`
	SessionPlacement string          `json:"session_placement,omitempty" ui:"label=Session ID placement,options=|path|cookie|header|query,group=XHTTP requests"`
	SessionKey       string          `json:"session_key,omitempty" ui:"label=Session ID key,group=XHTTP requests"`
	SeqPlacement     string          `json:"seq_placement,omitempty" ui:"label=Sequence placement,options=|path|cookie|header|query,group=XHTTP requests"`
	SeqKey           string          `json:"seq_key,omitempty" ui:"label=Sequence key,group=XHTTP requests"`
	DataPlacement    string          `json:"data_placement,omitempty" ui:"label=Uplink data placement,hint=cookie and header only work in packet-up mode,options=|auto|body|cookie|header,group=XHTTP requests"`
	DataKey          string          `json:"data_key,omitempty" ui:"label=Uplink data key,group=XHTTP requests"`
	ChunkSize        string          `json:"chunk_size,omitempty" ui:"label=Uplink chunk size,group=XHTTP requests"`
	NoGRPCHeader     bool            `json:"no_grpc_header,omitempty" ui:"label=No gRPC header (client),group=XHTTP streaming"`
	NoSSEHeader      bool            `json:"no_sse_header,omitempty" ui:"label=No SSE header (server),group=XHTTP streaming"`
	MaxPostBytes     string          `json:"max_post_bytes,omitempty" ui:"label=Max bytes per POST,hint=1000000 when empty,group=XHTTP streaming"`
	MinPostInterval  string          `json:"min_post_interval,omitempty" ui:"label=Min POST interval (ms),hint=30 when empty,group=XHTTP streaming"`
	MaxBufferedPosts int             `json:"max_buffered_posts,omitempty" ui:"label=Max buffered POSTs (server),group=XHTTP streaming"`
	StreamUpSecs     string          `json:"stream_up_secs,omitempty" ui:"label=Stream-up keepalive (s),hint=Server side. 20-80 when empty.,group=XHTTP streaming"`
	MaxHeaderBytes   int             `json:"max_header_bytes,omitempty" ui:"label=Max request header bytes (server),group=XHTTP streaming"`
	XMUX             *XMUX           `json:"xmux,omitempty"`
	DownloadSettings json.RawMessage `json:"download_settings,omitempty" ui:"label=Download settings,hint=Xray downloadSettings object that sends the download over another address. Client side.,group=XHTTP extra"`
	Extra            json.RawMessage `json:"extra,omitempty" ui:"label=Extra,hint=Any other XHTTP key, merged over everything above on both sides,group=XHTTP extra"`
}

// XMUX is how an XHTTP client reuses its connections.
type XMUX struct {
	MaxConcurrency string `json:"max_concurrency,omitempty" ui:"label=Max concurrency,hint=Set this or max connections,group=XMUX (client)"`
	MaxConnections string `json:"max_connections,omitempty" ui:"label=Max connections,group=XMUX (client)"`
	ReuseTimes     string `json:"reuse_times,omitempty" ui:"label=Max reuse times,group=XMUX (client)"`
	RequestTimes   string `json:"request_times,omitempty" ui:"label=Max requests per connection,group=XMUX (client)"`
	ReusableSecs   string `json:"reusable_secs,omitempty" ui:"label=Max reusable seconds,group=XMUX (client)"`
	KeepAlive      int    `json:"keep_alive,omitempty" ui:"label=Keepalive period (s),group=XMUX (client)"`
}

// KCP tunes mKCP.
type KCP struct {
	Header      string `json:"header,omitempty" ui:"label=Packet disguise,options=|srtp|utp|wechat|dtls|wireguard,group=mKCP"`
	MTU         int    `json:"mtu,omitempty" ui:"label=MTU,group=mKCP"`
	TTI         int    `json:"tti,omitempty" ui:"label=TTI (ms),group=mKCP"`
	Up          int    `json:"up,omitempty" ui:"label=Uplink capacity (MB/s),group=mKCP"`
	Down        int    `json:"down,omitempty" ui:"label=Downlink capacity (MB/s),group=mKCP"`
	Congestion  bool   `json:"congestion,omitempty" ui:"label=Congestion control,group=mKCP"`
	ReadBuffer  int    `json:"read_buffer,omitempty" ui:"label=Read buffer (MB),group=mKCP"`
	WriteBuffer int    `json:"write_buffer,omitempty" ui:"label=Write buffer (MB),group=mKCP"`
}

// GRPC tunes the gRPC transport.
type GRPC struct {
	Authority           string `json:"authority,omitempty" ui:"label=Authority,group=gRPC"`
	MultiMode           bool   `json:"multi_mode,omitempty" ui:"label=Multi mode,group=gRPC"`
	IdleTimeout         int    `json:"idle_timeout,omitempty" ui:"label=Idle timeout (s),group=gRPC"`
	HealthCheckTimeout  int    `json:"health_check_timeout,omitempty" ui:"label=Health check timeout (s),group=gRPC"`
	PermitWithoutStream bool   `json:"permit_without_stream,omitempty" ui:"label=Ping without streams,group=gRPC"`
	InitialWindows      int    `json:"initial_windows_size,omitempty" ui:"label=Initial window size,group=gRPC"`
	UserAgent           string `json:"user_agent,omitempty" ui:"label=User agent,group=gRPC"`
}

// Sockopt tunes the server's listening socket.
type Sockopt struct {
	TCPFastOpen       bool            `json:"tcp_fast_open,omitempty" ui:"label=TCP Fast Open"`
	MPTCP             bool            `json:"mptcp,omitempty" ui:"label=Multipath TCP"`
	Congestion        string          `json:"tcp_congestion,omitempty" ui:"label=TCP congestion,hint=Such as bbr"`
	KeepAliveInterval int             `json:"keepalive_interval,omitempty" ui:"label=Keepalive interval (s)"`
	KeepAliveIdle     int             `json:"keepalive_idle,omitempty" ui:"label=Keepalive idle (s)"`
	UserTimeout       int             `json:"user_timeout,omitempty" ui:"label=TCP user timeout (ms)"`
	MaxSeg            int             `json:"max_seg,omitempty" ui:"label=TCP max segment"`
	WindowClamp       int             `json:"window_clamp,omitempty" ui:"label=TCP window clamp"`
	Mark              int             `json:"mark,omitempty" ui:"label=Socket mark"`
	Interface         string          `json:"interface,omitempty" ui:"label=Bind to interface"`
	V6Only            bool            `json:"v6_only,omitempty" ui:"label=IPv6 only"`
	TrustedXFF        []string        `json:"trusted_xff,omitempty" ui:"label=Trust X-Forwarded-For only with,hint=Header names a proxy must send for X-Forwarded-For to be believed. Empty always believes it."`
	Custom            json.RawMessage `json:"custom,omitempty" ui:"label=Custom socket options,hint=Xray customSockopt array"`
}

// Security describes the TLS layer. Server-only fields never leave the panel in client output.
type Security struct {
	Type        string    `json:"type" ui:"label=Security,options=none|tls|reality"`
	SNI         string    `json:"sni,omitempty" ui:"label=SNI,hint=The name clients ask for. Empty uses the address they connect to.,show=type:tls"`
	ALPN        []string  `json:"alpn,omitempty" ui:"label=ALPN,show=type:tls|reality,advanced"`
	Fingerprint string    `json:"fingerprint,omitempty" ui:"label=uTLS fingerprint,options=|chrome|firefox|safari|ios|android|edge|random,show=type:tls|reality,advanced"`
	Insecure    bool      `json:"insecure,omitempty" ui:"label=Allow insecure,hint=Clients skip the certificate check. Only for self-signed certificates.,show=type:tls,advanced"`
	CertPath    string    `json:"cert_path,omitempty" ui:"label=Certificate path,hint=Path on the node,show=type:tls"`
	KeyPath     string    `json:"key_path,omitempty" ui:"label=Key path,hint=Path on the node,show=type:tls"`
	ECHKey      string    `json:"ech_key,omitempty" ui:"label=ECH key,show=type:tls,advanced"`
	ECHConfig   string    `json:"ech_config,omitempty" ui:"label=ECH config,show=type:tls,advanced"`
	MinVersion  string    `json:"min_version,omitempty" ui:"label=Lowest TLS version,options=|1.2|1.3,show=type:tls;core:xray,group=More TLS"`
	MaxVersion  string    `json:"max_version,omitempty" ui:"label=Highest TLS version,options=|1.2|1.3,show=type:tls;core:xray,group=More TLS"`
	Ciphers     []string  `json:"cipher_suites,omitempty" ui:"label=TLS 1.2 cipher suites,show=type:tls;core:xray,group=More TLS"`
	Curves      []string  `json:"curves,omitempty" ui:"label=Key exchange groups,show=type:tls;core:xray,group=More TLS"`
	RejectSNI   bool      `json:"reject_unknown_sni,omitempty" ui:"label=Reject unknown server names,show=type:tls;core:xray,group=More TLS"`
	Resumption  bool      `json:"session_resumption,omitempty" ui:"label=Session resumption,show=type:tls;core:xray,group=More TLS"`
	PinnedCert  string    `json:"pinned_cert_sha256,omitempty" ui:"label=Pinned certificate SHA-256 (client),hint=Clients accept only this certificate. Separate several with commas.,show=type:tls,group=More TLS"`
	VerifyName  string    `json:"verify_name,omitempty" ui:"label=Verify certificate name (client),show=type:tls;core:xray,group=More TLS"`
	Reality     *Reality  `json:"reality,omitempty" ui:"show=type:reality;core:xray"`
	ACME        *ACME     `json:"acme,omitempty"`
	Existing    *Existing `json:"existing,omitempty"`
}

// UnmarshalJSON also accepts the older "caddy" key for an existing certificate.
func (s *Security) UnmarshalJSON(b []byte) error {
	type plain Security
	var v struct {
		plain
		Caddy *Existing `json:"caddy,omitempty"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*s = Security(v.plain)
	if s.Existing == nil {
		s.Existing = v.Caddy
	}
	return nil
}

// ACMEDir is where daemons keep certificates they obtained. An agent with another data directory maps it.
const ACMEDir = "/data/acme"

// ACME asks the daemon to get and renew a Let's Encrypt certificate for a domain on its own.
type ACME struct {
	Domain string `json:"domain"`
	Email  string `json:"email,omitempty"`
}

// Paths returns where the certificate and key live under dir.
func (a ACME) Paths(dir string) (cert, key string) {
	return dir + "/" + a.Domain + "/fullchain.pem", dir + "/" + a.Domain + "/privkey.pem"
}

// ExistingDirs are where daemons search for certificates another tool keeps when the inbound names no folder:
// Caddy's data folder and certbot's config folder, as mounted into the container or on a native install.
var ExistingDirs = []string{"/caddy", "/letsencrypt", "/etc/letsencrypt", "/var/lib/caddy/.local/share/caddy"}

// Existing reuses a certificate another tool on the node already keeps, such as Caddy or certbot.
type Existing struct {
	Domain string `json:"domain"`        // the name on the certificate, *.example.com for a wildcard
	Dir    string `json:"dir,omitempty"` // a folder to search instead of ExistingDirs
}

// ExistingCopyDir is where daemons keep their own copy of an existing certificate, so the core reads a stable path.
const ExistingCopyDir = "/data/existing-certs"

// Paths returns where the daemon's copy of the certificate and key live under dir.
func (e Existing) Paths(dir string) (cert, key string) {
	name := e.Domain
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		name = "wildcard_." + rest
	}
	return dir + "/" + name + "/fullchain.pem", dir + "/" + name + "/privkey.pem"
}

// Reality holds REALITY handshake settings.
type Reality struct {
	Dest        string   `json:"dest" ui:"label=Handshake target,hint=host:port of a real TLS 1.3 site"`
	ServerNames []string `json:"server_names" ui:"label=Server names"`
	PrivateKey  string   `json:"private_key,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortIDs    []string `json:"short_ids" ui:"label=Short IDs"`
	SpiderX     string   `json:"spider_x,omitempty" ui:"label=Spider X,advanced"`
	XVer        int      `json:"xver,omitempty"` // send a PROXY protocol header of this version to the target, 0 for none

	MinClientVer  string          `json:"min_client_ver,omitempty" ui:"label=Min client version,group=More REALITY"`
	MaxClientVer  string          `json:"max_client_ver,omitempty" ui:"label=Max client version,group=More REALITY"`
	MaxTimeDiff   int             `json:"max_time_diff,omitempty" ui:"label=Max clock difference (ms),group=More REALITY"`
	Mldsa65Seed   string          `json:"mldsa65_seed,omitempty" ui:"label=ML-DSA-65 seed (server),hint=From xray mldsa65,group=More REALITY"`
	Mldsa65Verify string          `json:"mldsa65_verify,omitempty" ui:"label=ML-DSA-65 verify key (client),group=More REALITY"`
	LimitUpload   json.RawMessage `json:"limit_fallback_upload,omitempty" ui:"label=Limit fallback upload,hint=Xray limitFallbackUpload object,group=More REALITY"`
	LimitDownload json.RawMessage `json:"limit_fallback_download,omitempty" ui:"label=Limit fallback download,hint=Xray limitFallbackDownload object,group=More REALITY"`
}

// Options are protocol specific knobs, each one only used by the protocols that know it.
type Options struct {
	Flow        string                 `json:"flow,omitempty" ui:"label=Flow,options=|xtls-rprx-vision,show=protocol:vless"`
	Decryption  string                 `json:"decryption,omitempty" ui:"label=VLESS decryption (server),hint=Post-quantum VLESS encryption. Empty means none.,show=protocol:vless;core:xray,advanced"`
	Encryption  string                 `json:"encryption,omitempty" ui:"label=VLESS encryption (client),hint=The matching half clients get,show=protocol:vless;core:xray,advanced"`
	Fallbacks   json.RawMessage        `json:"fallbacks,omitempty" ui:"label=Fallbacks,hint=Xray fallbacks array. TCP with TLS or REALITY only.,show=protocol:vless|trojan;core:xray,advanced"`
	Method      string                 `json:"method,omitempty" ui:"label=Cipher,options=2022-blake3-aes-128-gcm|2022-blake3-aes-256-gcm|chacha20-ietf-poly1305|aes-128-gcm|aes-256-gcm,show=protocol:shadowsocks"`
	ServerKey   string                 `json:"server_key,omitempty" ui:"label=Server key,show=protocol:shadowsocks"`
	UpMbps      int                    `json:"up_mbps,omitempty" ui:"label=Server upload (Mbps),hint=How fast the server sends at most. Clients get it as their download speed. Empty leaves it to the client.,show=protocol:hysteria2,advanced"`
	DownMbps    int                    `json:"down_mbps,omitempty" ui:"label=Server download (Mbps),hint=How fast the server receives at most. Clients get it as their upload speed.,show=protocol:hysteria2,advanced"`
	Obfs        string                 `json:"obfs,omitempty" ui:"label=Obfuscation,options=|salamander|gecko,show=protocol:hysteria2,advanced"`
	ObfsPass    string                 `json:"obfs_pass,omitempty" ui:"label=Obfuscation password,show=protocol:hysteria2,advanced"`
	Masquerade  string                 `json:"masquerade,omitempty" ui:"label=Masquerade URL,show=protocol:hysteria2,advanced"`
	Ports       string                 `json:"ports,omitempty" ui:"label=Port hopping range,hint=Clients hop between ports in this range like 20000-30000. Forward the range to the inbound port on the node yourself. The panel does not.,show=protocol:hysteria2,advanced"`
	HopInterval string                 `json:"hop_interval,omitempty" ui:"label=Port hop interval (client),hint=Such as 30s,show=protocol:hysteria2,advanced"`
	IgnoreBW    bool                   `json:"ignore_client_bandwidth,omitempty" ui:"label=Ignore client bandwidth,hint=Clients are told to use BBR instead of their own speed settings.,show=protocol:hysteria2;core:singbox,advanced"`
	UDPRelay    string                 `json:"udp_relay_mode,omitempty" ui:"label=UDP relay mode (client),options=|native|quic,show=protocol:tuic,advanced"`
	IdleCheck   string                 `json:"idle_session_check_interval,omitempty" ui:"label=Idle session check interval (client),hint=Such as 30s,show=protocol:anytls,advanced"`
	IdleTimeout string                 `json:"idle_session_timeout,omitempty" ui:"label=Idle session timeout (client),hint=Such as 30s,show=protocol:anytls,advanced"`
	MinIdle     int                    `json:"min_idle_session,omitempty" ui:"label=Idle sessions kept open (client),show=protocol:anytls,advanced"`
	NaiveConc   int                    `json:"naive_concurrency,omitempty" ui:"label=Parallel tunnels (client),hint=NaiveProxy insecure-concurrency. Easier to fingerprint.,show=protocol:naive,advanced"`
	NaiveExtra  map[string]string      `json:"naive_extra_headers,omitempty" ui:"label=Extra request headers (client),show=protocol:naive,advanced"`
	NaiveQUIC   bool                   `json:"naive_quic,omitempty" ui:"label=Clients use QUIC (HTTP/3),hint=Needs the port open for UDP too.,show=protocol:naive;core:singbox,advanced"`
	UoT         bool                   `json:"udp_over_tcp,omitempty" ui:"label=UDP over TCP (client),show=protocol:shadowsocks,advanced"`
	CongestCtl  string                 `json:"congestion,omitempty" ui:"label=Congestion control,options=bbr|cubic|new_reno,show=protocol:tuic,advanced"`
	ZeroRTT     bool                   `json:"zero_rtt,omitempty" ui:"label=0-RTT,show=protocol:tuic,advanced"`
	Heartbeat   string                 `json:"heartbeat,omitempty" ui:"label=Heartbeat,show=protocol:tuic,advanced"`
	Handshake   string                 `json:"handshake,omitempty" ui:"label=Handshake server,hint=host:port,show=protocol:shadowtls"`
	STLSDetour  string                 `json:"detour,omitempty" ui:"label=Detour inbound tag,show=protocol:shadowtls,advanced"`
	PaddingSch  string                 `json:"padding,omitempty" ui:"label=Padding scheme,show=protocol:anytls,advanced"`
	WGSubnet    string                 `json:"wg_subnet,omitempty" ui:"label=Tunnel subnet,hint=Each user gets one address from it. Example 10.8.0.0/16,show=protocol:wireguard"`
	WGPrivate   string                 `json:"wg_private,omitempty" ui:"label=Server private key,show=protocol:wireguard,advanced"`
	WGPublic    string                 `json:"wg_public,omitempty" ui:"label=Server public key,show=protocol:wireguard,advanced"`
	WGMTU       int                    `json:"wg_mtu,omitempty" ui:"label=MTU,show=protocol:wireguard,advanced"`
	WGDNS       string                 `json:"wg_dns,omitempty" ui:"label=DNS for clients,show=protocol:wireguard,advanced"`
	MTMode      string                 `json:"mt_mode,omitempty" ui:"label=Disguise,options=faketls|padded,show=protocol:mtproto"`
	MTDomain    string                 `json:"mt_domain,omitempty" ui:"label=Cover site,hint=A real site Telegram traffic pretends to be. Unrecognised visitors are sent there.,show=protocol:mtproto"`
	TPlatforms  []TurnablePlatformSpec `json:"t_platforms,omitempty"` // call platforms clients reach the server through
	TRoutes     []TurnableRouteSpec    `json:"t_routes,omitempty"`    // where the tunnel leads, one entry per destination
	TTarget     string                 `json:"t_target,omitempty"`    // older single destination, read as the route "main"
	TSocket     string                 `json:"t_socket,omitempty"`

	TSplit      bool              `json:"t_split,omitempty" ui:"label=One connection per destination,hint=Subscriptions list each destination on its own instead of one connection carrying all of them.,show=protocol:turnable"`
	TGateway    string            `json:"t_gateway,omitempty" ui:"label=Gateway,hint=Address clients send traffic to as address or address:port. Empty uses the first host of this inbound.,show=protocol:turnable,advanced"`
	TCloak      string            `json:"t_cloak,omitempty" ui:"label=Traffic disguise,hint=How the tunnel's packets look on the wire. srtp when empty.,options=|srtp|mask|none,show=protocol:turnable,advanced"`
	TGrace      string            `json:"t_grace,omitempty" ui:"label=Reconnect grace,hint=How long a session that lost every connection waits for the client. 1m when empty.,show=protocol:turnable,advanced"`
	TRetries    int               `json:"t_retries,omitempty" ui:"label=Retries before switching platform,hint=Failed attempts on one platform before the app tries the next. -1 never switches.,show=protocol:turnable,advanced"`
	TRandomize  bool              `json:"t_randomize,omitempty" ui:"label=Shuffle equal priorities,hint=Apps pick at random among platforms of the same priority instead of in list order.,show=protocol:turnable,advanced"`
	TPrivate    string            `json:"t_private,omitempty" ui:"label=Server private key,show=protocol:turnable,advanced"`
	TPublic     string            `json:"t_public,omitempty" ui:"label=Server public key,show=protocol:turnable,advanced"`
	TBill       bool              `json:"t_bill,omitempty" ui:"label=Count traffic toward limits,hint=Off by default, because a destination that is one of the panel's inbounds counts the same traffic again.,show=protocol:turnable"`
	NaiveDest   string            `json:"naive_dest,omitempty" ui:"label=Site address,hint=Where visitors and failed logins are sent, as host:port. Usually your web server.,show=core:naive"`
	NaiveTLS    bool              `json:"naive_dest_tls,omitempty" ui:"label=Site uses HTTPS,show=core:naive"`
	NaiveSNI    string            `json:"naive_dest_sni,omitempty" ui:"label=Site server name,hint=Sent to the site over HTTPS. Empty uses the name the visitor asked for.,show=core:naive,advanced"`
	NaiveSkip   bool              `json:"naive_dest_insecure,omitempty" ui:"label=Skip site certificate check,show=core:naive,advanced"`
	NaiveProxy  string            `json:"naive_dest_proxy,omitempty" ui:"label=PROXY protocol to the site,hint=Tells the site the visitor's real address,options=|v1|v2,show=core:naive"`
	NaiveHeader string            `json:"naive_ip_header,omitempty" ui:"label=Client IP header,hint=Header that carries the visitor's address to the site. Empty means X-Forwarded-For and none means no header.,show=core:naive"`
	TJDest      string            `json:"trojan_dest,omitempty" ui:"label=Site address,hint=Where visitors and failed logins are sent once TLS is off, as host:port. Usually your web server.,show=core:trojan"`
	TJTLS       bool              `json:"trojan_dest_tls,omitempty" ui:"label=Site uses HTTPS,show=core:trojan"`
	TJSNI       string            `json:"trojan_dest_sni,omitempty" ui:"label=Site server name,hint=Sent to the site over HTTPS. Empty uses the name the visitor asked for.,show=core:trojan,advanced"`
	TJSkip      bool              `json:"trojan_dest_insecure,omitempty" ui:"label=Skip site certificate check,show=core:trojan,advanced"`
	TJProxy     string            `json:"trojan_dest_proxy,omitempty" ui:"label=PROXY protocol to the site,hint=Tells the site the visitor's real address,options=|v1|v2,show=core:trojan"`
	TJIPHeader  string            `json:"trojan_ip_header,omitempty" ui:"label=Client IP header,hint=Reads visitors' HTTP requests and puts their address in this header, such as X-Forwarded-For. Empty passes the stream on untouched.,show=core:trojan"`
	TJHeaders   map[string]string `json:"trojan_dest_headers,omitempty" ui:"label=Extra site headers,hint=Set on every request to the site. Like the client IP header this makes the daemon read HTTP.,show=core:trojan,advanced"`
	TJBySNI     map[string]string `json:"trojan_sni_dest,omitempty" ui:"label=Site by server name,hint=A server name or *.example.com to host:port. Checked before ALPN and path.,show=core:trojan,advanced"`
	TJByALPN    map[string]string `json:"trojan_alpn_dest,omitempty" ui:"label=Site by ALPN,hint=An ALPN such as h2 to host:port.,show=core:trojan,advanced"`
	TJByPath    map[string]string `json:"trojan_path_dest,omitempty" ui:"label=Site by path,hint=A path prefix such as /blog to host:port. HTTP/1 only.,show=core:trojan,advanced"`
	TJPlain     string            `json:"trojan_plain,omitempty" ui:"label=Plain HTTP visitors,hint=What someone speaking plain HTTP to this port gets. Empty closes the connection.,options=|site|redirect|nginx,show=core:trojan,advanced"`
	TJMinTLS    string            `json:"trojan_tls_min,omitempty" ui:"label=Lowest TLS version,options=|1.2|1.3,show=core:trojan,advanced"`
	TJCiphers   []string          `json:"trojan_ciphers,omitempty" ui:"label=TLS 1.2 cipher suites,hint=Go names such as TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256. TLS 1.3 suites are fixed.,show=core:trojan,advanced"`
	TJCurves    []string          `json:"trojan_curves,omitempty" ui:"label=Key exchange groups,hint=X25519MLKEM768 X25519 P-256 P-384 or P-521 in order of preference,show=core:trojan,advanced"`
	TJNoTicket  bool              `json:"trojan_no_tickets,omitempty" ui:"label=Turn off session tickets,show=core:trojan,advanced"`
	TJUDPIdle   int               `json:"trojan_udp_timeout,omitempty" ui:"label=UDP idle timeout (s),hint=60 when empty,show=core:trojan,advanced"`
	TJFastOpen  bool              `json:"trojan_fast_open,omitempty" ui:"label=TCP Fast Open,show=core:trojan,advanced"`
	TJReuse     bool              `json:"trojan_reuse_port,omitempty" ui:"label=Reuse port,show=core:trojan,advanced"`
	TJNagle     bool              `json:"trojan_nagle,omitempty" ui:"label=Keep Nagle's algorithm,show=core:trojan,advanced"`
	TJNoAlive   bool              `json:"trojan_no_keepalive,omitempty" ui:"label=Turn off TCP keep-alive,show=core:trojan,advanced"`
	WGAddress   string            `json:"wg_address,omitempty"` // a user's own tunnel address, filled in for client profiles
	Auth        bool              `json:"auth,omitempty" ui:"label=Require auth,show=protocol:socks|http|mixed"`
	UDP         bool              `json:"udp,omitempty"` // unused, socks inbounds always carry UDP
	Mux         *Mux              `json:"mux,omitempty"`
	Fragment    *Frag             `json:"fragment,omitempty"`
	AcceptProxy bool              `json:"accept_proxy,omitempty"` // expect a PROXY protocol header, set when an edge sits in front
	Guard       *Guard            `json:"guard,omitempty"`
}

// Guard defaults.
const (
	GuardInterval = 30
	GuardTimeout  = 5
	GuardFailures = 3
	GuardGiveUp   = 3
)

// Guard watches an inbound that cloaks as a real site. While the core is down the daemon serves the port itself and
// passes every connection to the site, and a core that stops answering is restarted.
type Guard struct {
	Enabled  bool   `json:"enabled"`
	Target   string `json:"target,omitempty"`   // host:port of the real site, taken from the inbound when empty
	SNI      string `json:"sni,omitempty"`      // server name the probes send, taken from the inbound when empty
	XVer     *int   `json:"xver,omitempty"`     // PROXY header version sent to the target, taken from the inbound when nil
	Interval int    `json:"interval,omitempty"` // seconds between probes
	Timeout  int    `json:"timeout,omitempty"`  // seconds one probe may take
	Failures int    `json:"failures,omitempty"` // failed probes in a row before the core is restarted
	Takeover *bool  `json:"takeover,omitempty"` // serve the port while the core is down, on when nil
	Restart  *bool  `json:"restart,omitempty"`  // restart a core that stops answering, on when nil
	GiveUp   int    `json:"give_up,omitempty"`  // failed recoveries in a row before the core is stopped and the site served directly
}

// FlowApplies reports whether an XTLS flow can work, which takes raw TCP under TLS or REALITY, or VLESS encryption.
func FlowApplies(t Transport, s Security, o Options) bool {
	if o.Decryption != "" && o.Decryption != "none" {
		return true
	}
	return (t.Type == "" || t.Type == TransportTCP) && (s.Type == SecurityTLS || s.Type == SecurityReality)
}

// Mux is client side multiplexing, advertised to clients through subscriptions.
type Mux struct {
	Enabled     bool   `json:"enabled" ui:"label=Multiplex"`
	Protocol    string `json:"protocol,omitempty" ui:"label=Mux protocol,options=h2mux|smux|yamux,advanced"`
	Concurrency int    `json:"concurrency,omitempty" ui:"label=Concurrency,advanced"`
	Padding     bool   `json:"padding,omitempty" ui:"label=Padding,advanced"`
	XUDP        int    `json:"xudp_concurrency,omitempty"` // Xray only
	XUDP443     string `json:"xudp_443,omitempty"`         // Xray only: reject, allow or skip
}

// MuxOn reports whether the client should multiplex. Xray refuses TCP over Mux.Cool on XHTTP and with XTLS flows.
func (u Upstream) MuxOn() bool {
	m := u.Options.Mux
	return m != nil && m.Enabled && u.Transport.Type != TransportXHTTP && u.Options.Flow == ""
}

// Frag is client side TLS fragmentation, advertised to clients through subscriptions.
type Frag struct {
	Enabled  bool   `json:"enabled" ui:"label=Fragment TLS hello"`
	Packets  string `json:"packets,omitempty" ui:"label=Packets,advanced"`
	Length   string `json:"length,omitempty" ui:"label=Length,advanced"`
	Interval string `json:"interval,omitempty" ui:"label=Interval (ms),advanced"`
}

// Outbound kinds.
const (
	OutDirect = "direct"
	OutBlock  = "block"
	OutProxy  = "proxy"
	OutWarp   = "warp"
)

// Outbound is where traffic leaves the daemon.
type Outbound struct {
	Tag       string    `json:"tag"`
	Kind      string    `json:"kind"`
	Upstream  *Upstream `json:"upstream,omitempty"`
	Interface string    `json:"interface,omitempty"` // bind to a network interface
	Strategy  string    `json:"strategy,omitempty"`  // domain strategy for direct
	Warp      *Warp     `json:"warp,omitempty"`      // a WireGuard exit, used by the warp kind
}

// Warp is a WireGuard identity a core dials out with.
type Warp struct {
	PrivateKey string   `json:"private_key"`
	PeerKey    string   `json:"peer_key"`
	Addresses  []string `json:"addresses"` // with prefix lengths
	Endpoint   string   `json:"endpoint"`  // host:port
	Reserved   [3]int   `json:"reserved"`
	MTU        int      `json:"mtu,omitempty"`
}

// Upstream is a remote proxy server, used for chained outbounds and for client profiles.
type Upstream struct {
	Name      string    `json:"name"`
	Protocol  string    `json:"protocol"`
	Address   string    `json:"address"`
	Port      int       `json:"port"`
	UUID      string    `json:"uuid,omitempty"`
	Password  string    `json:"password,omitempty"`
	Username  string    `json:"username,omitempty"`
	Transport Transport `json:"transport"`
	Security  Security  `json:"security"`
	Options   Options   `json:"options"`
	Inner     *Upstream `json:"inner,omitempty"`    // what runs inside this one, e.g. shadowsocks under shadowtls
	RawLink   string    `json:"raw_link,omitempty"` // a link written by hand, served exactly as it is
}

// Rule routes matching traffic to an outbound.
type Rule struct {
	Name         string   `json:"name,omitempty"`
	InboundTags  []string `json:"inbound_tags,omitempty"`
	Users        []string `json:"users,omitempty"`
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	DomainKw     []string `json:"domain_keyword,omitempty"`
	GeoSite      []string `json:"geosite,omitempty"`
	GeoIP        []string `json:"geoip,omitempty"`
	IPCIDR       []string `json:"ip_cidr,omitempty"`
	Port         []string `json:"port,omitempty"`
	Network      string   `json:"network,omitempty"`
	Protocol     []string `json:"protocol,omitempty"` // sniffed protocol such as bittorrent or quic
	Outbound     string   `json:"outbound"`
}

// HTTPDisguise reads the Host names and paths of a raw TCP transport dressed as HTTP, comma separated.
func (t Transport) HTTPDisguise() (host, path string, ok bool) {
	var h struct {
		Type    string `json:"type"`
		Request struct {
			Path    []string `json:"path"`
			Headers struct {
				Host []string `json:"Host"`
			} `json:"headers"`
		} `json:"request"`
	}
	if (t.Type != "" && t.Type != TransportTCP) || json.Unmarshal(t.TCPHeader, &h) != nil || h.Type != "http" {
		return "", "", false
	}
	return strings.Join(h.Request.Headers.Host, ","), strings.Join(h.Request.Path, ","), true
}

// NewHTTPDisguise is the Xray header object for comma separated Host names and paths.
func NewHTTPDisguise(host, path string) json.RawMessage {
	request := map[string]any{}
	if path != "" {
		request["path"] = strings.Split(path, ",")
	}
	if host != "" {
		request["headers"] = map[string]any{"Host": strings.Split(host, ",")}
	}
	raw, _ := json.Marshal(map[string]any{"type": "http", "request": request})
	return raw
}
