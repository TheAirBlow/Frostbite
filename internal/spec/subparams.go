package spec

import (
	"slices"
	"strings"
)

// Groups of app options, as the settings screen folds them.
const (
	groupHappBanner  = "Happ: banners"
	groupHappMoving  = "Happ: moving to another domain"
	groupHappApp     = "Happ: app behaviour"
	groupHappNetwork = "Happ: connection"
	groupHappTunnel  = "Happ: tunnel and apps"
	groupHiddify     = "Hiddify"
)

// SubParamFields lists the app options a subscription can carry. Each path is the header it is sent as.
func SubParamFields() []Field {
	var out []Field
	add := func(group, typ string, names ...string) {
		for _, n := range names {
			name, label, _ := strings.Cut(n, "=")
			out = append(out, Field{Path: name, Label: label, Type: typ, Group: group})
		}
	}
	choice := func(group, name, label string, options ...string) {
		out = append(out, Field{Path: name, Label: label, Type: "string", Group: group, Options: append([]string{""}, options...)})
	}
	flag := func(group string, names ...string) {
		for _, n := range names {
			name, label, _ := strings.Cut(n, "=")
			choice(group, name, label, "true", "false")
		}
	}

	add(groupHappBanner, "string", "sub-info-text=Banner text", "sub-info-button-text=Banner button text")
	add(groupHappBanner, "string", "sub-info-button-link=Banner button link")
	choice(groupHappBanner, "sub-info-color", "Banner color", "blue", "green", "red")
	flag(groupHappBanner, "sub-expire=Warn before the subscription ends")
	add(groupHappBanner, "string", "sub-expire-button-link=Renew button link")
	flag(groupHappBanner, "notification-subs-expire=Notify before the subscription ends")

	add(groupHappMoving, "string", "providerid=Provider ID", "new-domain=New domain")
	add(groupHappMoving, "url", "new-url=New subscription address", "fallback-url=Fallback address")

	flag(groupHappApp, "hide-settings=Hide server settings", "subscription-always-hwid-enable=Always send the device id",
		"subscription-autoconnect=Connect on start", "subscription-ping-onopen-enabled=Ping on open",
		"subscription-auto-update-enable=Auto update", "subscription-auto-update-open-enable=Update on open",
		"subscriptions-collapse=Collapsible subscriptions", "subscriptions-expand-now=Expand subscriptions",
		"subscription-pin=Pin the subscription", "hide-vpn-icon=Hide the VPN icon", "dont-use-filter=Keep unfiltered server list",
		"manual-block-user-agent=Lock the user agent")
	choice(groupHappApp, "subscription-autoconnect-type", "Server to connect to", "lastused", "lowestdelay", "random")
	choice(groupHappApp, "subscriptions-sort-type", "Server order", "without", "ping", "alphabet")
	add(groupHappApp, "number", "subscription-request-timeout=Request timeout, seconds", "autoswitch-on-wifi-timeout=Wi-Fi switch delay, minutes")
	choice(groupHappApp, "autoswitch-on-wifi", "On joining Wi-Fi", "disabled", "push", "switch", "switch_push")
	add(groupHappApp, "string", "change-user-agent=User agent", "app-auto-start=Start with the phone")
	choice(groupHappApp, "user-agent-geo-files", "User agent for geo files", "safari-mac", "chrome-win", "safari-ios", "firefox-win", "chrome-android")
	add(groupHappApp, "json", "color-profile=Color theme")

	flag(groupHappNetwork, "routing-enable=Routing", "fragmentation-enable=Fragmentation", "noises-enable=Noises",
		"mux-enable=Mux", "sniffing-enable=Sniffing", "server-address-resolve-enable=Resolve server addresses",
		"dns-from-json-enable=Take DNS from the config", "no-limit-enabled=No limit mode", "no-limit-xhttp-enabled=No limit mode for XHTTP")
	add(groupHappNetwork, "string", "fragmentation-packets=Fragment packets", "fragmentation-length=Fragment length",
		"fragmentation-interval=Fragment interval", "fragmentation-maxsplit=Fragment max split")
	choice(groupHappNetwork, "noises-packet-type", "Noise type", "array", "str", "hex", "base64")
	add(groupHappNetwork, "string", "noises-packet=Noise packet", "noises-delay=Noise delay", "noises-rand=Noise random length", "noises-rand-range=Noise random range")
	add(groupHappNetwork, "string", "mux-tcp-connections=Mux TCP connections", "mux-xudp-connections=Mux XUDP connections", "mux-quic=Mux QUIC handling")
	choice(groupHappNetwork, "ping-type", "Ping type", "proxy", "proxy-head", "tcp", "icmp")
	choice(groupHappNetwork, "proxy-ping-mode", "Proxy ping mode", "default", "double", "keepalive")
	add(groupHappNetwork, "number", "proxy-ping-timeout=Ping timeout, seconds")
	choice(groupHappNetwork, "ping-result", "Ping shown as", "time", "icon")
	add(groupHappNetwork, "url", "check-url-via-proxy=Ping address", "server-address-resolve-dns-domain=Resolver address")
	add(groupHappNetwork, "string", "server-address-resolve-dns-ip=Resolver IP")

	flag(groupHappTunnel, "proxy-enable=System proxy mode", "tun-enable=TUN mode", "xray-tun-enable=Xray TUN",
		"inbound-http-enable=Local HTTP proxy", "block-bind-to-tunnel-enable=Block binding to the tunnel",
		"include-all-networks-enable=Include all networks", "exclude-local-networks-enable=Exclude local networks",
		"exclude-apns-enable=Exclude Apple push", "subscription-alternative-hwid-enabled=Alternative device id")
	choice(groupHappTunnel, "tun-type", "TUN engine", "default", "singbox", "tun2proxy", "xray")
	choice(groupHappTunnel, "tun-mode", "TUN stack", "system", "gvisor")
	add(groupHappTunnel, "number", "xray-tun-mtu=Xray TUN MTU")
	add(groupHappTunnel, "string", "exclude-routes=Excluded routes", "exclude-routes-set=Replace excluded routes")
	for _, os := range []string{"", "-windows", "-macos", "-linux"} {
		name := cmpName(os)
		choice(groupHappTunnel, "per-app-proxy-mode"+os, "Per app proxy, "+name, "off", "on", "bypass")
		if os == "" {
			add(groupHappTunnel, "string", "per-app-proxy-list=Per app list, Android", "per-app-proxy-list-invert=Apps left out, Android", "per-app-proxy-list-set=Replace app list, Android")
			continue
		}
		add(groupHappTunnel, "string", "per-app-proxy-list"+os+"-add=Add to app list, "+name, "per-app-proxy-list"+os+"-set=Replace app list, "+name)
	}
	for _, mode := range []string{"socks", "http"} {
		upper := strings.ToUpper(mode)
		choice(groupHappTunnel, mode+"-auth-mode", "Local "+upper+" authentication", "auto", "manual", "from-json", "disable")
		add(groupHappTunnel, "string", mode+"-auth-user=Local "+upper+" user", mode+"-auth-password=Local "+upper+" password")
	}
	add(groupHappTunnel, "json", "custom-tunnel-config=Custom tunnel config")

	add(groupHiddify, "string", "fragment=TLS fragmentation (size,sleep,method)")
	flag(groupHiddify, "block-quic=Block QUIC")
	choice(groupHiddify, "extra-security", "Extra security", "warp", "psiphon")
	add(groupHiddify, "number", "keep-top=Servers kept running, -1 for all")
	add(groupHiddify, "url", "ipinfo-url=IP check address")
	return slices.Clip(out)
}

func cmpName(os string) string {
	switch os {
	case "-windows":
		return "Windows"
	case "-macos":
		return "macOS"
	case "-linux":
		return "Linux"
	}
	return "Android"
}
