package share

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"

	"frostbite/internal/spec"
)

// Routing is what apps are told to send directly, through the proxy, or nowhere. Domains are written as
// "example.com" (with subdomains), "full:", "keyword:", "regexp:" or "geosite:", addresses as IPs, CIDRs or "geoip:".
type Routing struct {
	Enabled       bool     `json:"enabled"`
	DefaultDirect bool     `json:"default_direct"` // only the proxied lists go through the proxy
	DirectDomains []string `json:"direct_domains"`
	DirectIPs     []string `json:"direct_ips"`
	ProxyDomains  []string `json:"proxy_domains"`
	ProxyIPs      []string `json:"proxy_ips"`
	BlockDomains  []string `json:"block_domains"`
	BlockIPs      []string `json:"block_ips"`
}

// Where a rule sends what it matches, named like the outbounds of the generated configs.
const (
	routeBlock  = "block"
	routeProxy  = "proxy"
	routeDirect = "direct"
)

type routeList struct {
	target       string
	domains, ips []string
}

// lists returns the rules in the order they are matched.
func (r Routing) lists() []routeList {
	if !r.Enabled {
		return nil
	}
	return []routeList{
		{routeBlock, r.BlockDomains, r.BlockIPs},
		{routeProxy, r.ProxyDomains, r.ProxyIPs},
		{routeDirect, r.DirectDomains, r.DirectIPs},
	}
}

// Validate checks every entry is one the generated configs can express.
func (r Routing) Validate() error {
	r.Enabled = true
	for _, l := range r.lists() {
		for _, d := range l.domains {
			kind, value := domainEntry(d)
			if value == "" || strings.ContainsAny(value, ", \t\r\n") || (kind == "" && strings.Contains(value, ":")) {
				return spec.Invalid("client_routing."+l.target+"_domains", "%q is not a domain entry", d)
			}
		}
		for _, ip := range l.ips {
			if code, ok := strings.CutPrefix(ip, "geoip:"); ok && code != "" && !strings.ContainsAny(code, ", ") {
				continue
			}
			if _, err := prefixOf(ip); err != nil {
				return spec.Invalid("client_routing."+l.target+"_ips", "%q is not an address, CIDR or geoip: entry", ip)
			}
		}
	}
	return nil
}

// domainEntry splits an entry into its kind, empty for a plain suffix, and value.
func domainEntry(s string) (string, string) {
	for _, kind := range []string{"full", "keyword", "regexp", "geosite", "domain"} {
		if v, ok := strings.CutPrefix(s, kind+":"); ok {
			if kind == "domain" {
				kind = ""
			}
			return kind, v
		}
	}
	return "", s
}

func prefixOf(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// HappLink is the routing profile Happ and Throne import, empty when routing is off.
func (r Routing) HappLink(name string) string {
	if !r.Enabled {
		return ""
	}
	global := "true"
	if r.DefaultDirect {
		global = "false"
	}
	list := func(v []string) []string { return append([]string{}, v...) }
	// plain entries mean a keyword to Xray based apps
	sites := func(v []string) []string {
		out := []string{}
		for _, d := range v {
			if kind, value := domainEntry(d); kind == "" {
				d = "domain:" + value
			}
			out = append(out, d)
		}
		return out
	}
	raw, err := json.Marshal(map[string]any{
		"Name": name, "GlobalProxy": global,
		"DirectSites": sites(r.DirectDomains), "DirectIp": list(r.DirectIPs),
		"ProxySites": sites(r.ProxyDomains), "ProxyIp": list(r.ProxyIPs),
		"BlockSites": sites(r.BlockDomains), "BlockIp": list(r.BlockIPs),
	})
	if err != nil {
		return ""
	}
	return "happ://routing/onadd/" + base64.StdEncoding.EncodeToString(raw)
}

var clashDomainRules = map[string]string{
	"": "DOMAIN-SUFFIX", "full": "DOMAIN", "keyword": "DOMAIN-KEYWORD", "regexp": "DOMAIN-REGEX", "geosite": "GEOSITE",
}

// clashRules renders mihomo rules, the final match included.
func (r Routing) clashRules() []string {
	targets := map[string]string{routeBlock: "REJECT", routeProxy: "proxy", routeDirect: "DIRECT"}
	rules := []string{"GEOIP,PRIVATE,DIRECT,no-resolve"}
	for _, l := range r.lists() {
		to := targets[l.target]
		for _, d := range l.domains {
			kind, value := domainEntry(d)
			rules = append(rules, clashDomainRules[kind]+","+value+","+to)
		}
		for _, ip := range l.ips {
			if code, ok := strings.CutPrefix(ip, "geoip:"); ok {
				rules = append(rules, "GEOIP,"+strings.ToUpper(code)+","+to+",no-resolve")
				continue
			}
			p, err := prefixOf(ip)
			if err != nil {
				continue
			}
			kind := "IP-CIDR"
			if p.Addr().Is6() {
				kind = "IP-CIDR6"
			}
			rules = append(rules, kind+","+p.String()+","+to+",no-resolve")
		}
	}
	if r.Enabled && r.DefaultDirect {
		return append(rules, "MATCH,DIRECT")
	}
	return append(rules, "MATCH,proxy")
}

var singboxDomainKeys = map[string]string{"": "domain_suffix", "full": "domain", "keyword": "domain_keyword", "regexp": "domain_regex"}

// singboxRules renders sing-box route rules and the remote rule sets the geo entries need.
func (r Routing) singboxRules() (rules, sets []any) {
	seen := map[string]bool{}
	ruleSet := func(kind, code string) string {
		tag := kind + "-" + strings.ToLower(code)
		if !seen[tag] {
			seen[tag] = true
			sets = append(sets, map[string]any{"type": "remote", "tag": tag, "format": "binary",
				"url": "https://raw.githubusercontent.com/SagerNet/sing-" + kind + "/rule-set/" + tag + ".srs"})
		}
		return tag
	}
	for _, l := range r.lists() {
		match := map[string][]string{}
		for _, d := range l.domains {
			kind, value := domainEntry(d)
			if kind == "geosite" {
				match["rule_set"] = append(match["rule_set"], ruleSet("geosite", value))
				continue
			}
			match[singboxDomainKeys[kind]] = append(match[singboxDomainKeys[kind]], value)
		}
		private := false
		for _, ip := range l.ips {
			code, geo := strings.CutPrefix(ip, "geoip:")
			switch {
			case geo && code == "private":
				private = true
			case geo:
				match["rule_set"] = append(match["rule_set"], ruleSet("geoip", code))
			default:
				match["ip_cidr"] = append(match["ip_cidr"], ip)
			}
		}
		if len(match) == 0 && !private {
			continue
		}
		rule := map[string]any{}
		for k, v := range match {
			rule[k] = v
		}
		if private {
			rule["ip_is_private"] = true
		}
		if l.target == routeBlock {
			rule["action"] = "reject"
		} else {
			rule["outbound"] = l.target
		}
		rules = append(rules, rule)
	}
	return rules, sets
}

// xrayRules renders Xray routing rules. The first outbound, the proxy, takes whatever none of them match.
func (r Routing) xrayRules() []any {
	rules := []any{map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": routeDirect}}
	for _, l := range r.lists() {
		if len(l.domains) > 0 {
			domains := []string{}
			for _, d := range l.domains {
				if kind, value := domainEntry(d); kind == "" {
					d = "domain:" + value
				}
				domains = append(domains, d)
			}
			rules = append(rules, map[string]any{"type": "field", "domain": domains, "outboundTag": l.target})
		}
		if len(l.ips) > 0 {
			rules = append(rules, map[string]any{"type": "field", "ip": l.ips, "outboundTag": l.target})
		}
	}
	if r.Enabled && r.DefaultDirect {
		rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": routeDirect})
	}
	return rules
}
