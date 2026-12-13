# TODO

Done: panel, Xray / sing-box / edge daemons, nodes, inbounds, hosts, squads and plans, users with limits / resets / on-hold / device and IP limits, relay and chain bridges, routing, subscriptions (links, Clash, sing-box, Xray), user page, admin roles, resellers with quotas, WireGuard, automatic certificates, WARP, Telegram bot, webhooks, backups, CSV/JSON import and native 3x-ui / Marzban / Hiddify database import, i18n (en, ru, fa, zh) of all screens, user page branding (logo, accent, footer), live user updates for most sing-box protocols, ShadowTLS client profiles (sing-box and Clash), MTProto daemon with one secret per user, Turnable daemon.

## Not done yet
- MTProto: only tested against a client written for the tests and the panel round trip. Fake TLS, secrets and relaying work there, but a real Telegram client has not been tried; it connects straight to Telegram's data centers, with no ad tag
- DNS tunnel daemons (dnstt, slipstream): no per-user accounting is possible and clients have no share link format, so there is little for the panel to manage
- Turnable: never run against a real VK or VK Teams call. Panel links have only been tried with a Turnable client over a stand-in platform on loopback. VK's SFU mode is not implemented in Turnable, and its `public` flag is not exposed because squads decide who gets access
- PROXY protocol for sing-box inbounds behind an edge (upstream removed it)
- SSH client profiles (there is no SSH server in the panel)
- WireGuard for Xray: its WireGuard inbound reports no per-user traffic, so quotas would not work
- Subscription headers, app options and client routing: checked against client sources and Happ's docs, never against a running app. Non-ASCII text in Happ options other than the title and announcement is sent as raw UTF-8, which Happ may not decode
