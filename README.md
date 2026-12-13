# Frostbite
A VPN management panel built around the idea that servers and the panel should not care about each other.

- **Panel** (Go + Postgres) holds users, nodes, inbounds, routing and subscriptions, and serves the web UI.
- **Daemons** are one small binary per core (`agent-xray`, `agent-singbox`, `agent-mtproto`, `agent-turnable`, `agent-naive`, `agent-trojan`, `agent-wireguard`). They dial the panel, get their config pushed, and report usage back. Turning a daemon off pushes it an empty spec, so its core stops serving and frees its ports, and turning it back on starts the core again. A node can run any mix of them.
- **Bridges** are first class. A *relay* forwards raw traffic to one of your inbounds. A *chain* is a full server whose traffic leaves through another of your servers, or any proxy from a share link.
- **Frontend** is a server rendered Nuxt app (Tailwind + daisyUI) in its own container. It is the only thing that is published: it proxies `/api`, subscriptions, `/node` and the daemon websocket to the panel, which has no published port.
- **Monitoring** is optional: the panel exposes Prometheus metrics and ships a Grafana dashboard.

## Running it

```sh
cp .env.example .env        # set POSTGRES_PASSWORD at least
docker compose up -d
docker compose logs panel   # the first owner password is printed here when you did not set one
```

Open `http://localhost:8080` (the `web` service), then:

1. **Nodes -> Add node**, then **Add daemon** and pick a core. The panel shows a one line command to run on that server.
2. **Inbounds -> New inbound** and pick a recipe (VLESS Reality is a good start).
3. **Squads & plans -> New squad**, tick the inbound.
4. **Users -> New user**. Share their link, `/u/<token>`. A browser gets a page with setup steps, an app gets the subscription.

To run a daemon on the panel's own machine, put its token in `.env` and use `docker compose --profile xray up -d`.

## Monitoring
```sh
docker compose --profile monitoring up -d     # Prometheus, Grafana and node-exporter next to the panel
```

Grafana is on `http://127.0.0.1:3000` (`admin` / `GRAFANA_PASSWORD`) with the **Frostbite** dashboard already loaded; Prometheus is on `http://127.0.0.1:9090` and evaluates the rules in `docker/alerts.yml`.

The panel serves `/metrics` on its own port (`FROSTBITE_METRICS_ADDR`, `127.0.0.1:9091` by default, `0.0.0.0:9091` inside compose, never published). Set `FROSTBITE_METRICS_TOKEN` to require a bearer token, and `FROSTBITE_METRICS_PER_USER=false` to drop the per-user series on very large installs. What it covers:

- **Users:** counts by status, plan, owner, squad, tag, reset schedule and client app; expiry and usage buckets; activity windows; devices; per-user traffic, limits, expiry and live addresses.
- **Traffic:** billed and raw throughput by node and direction, windows of 1 h to 30 d from the hourly table, node limits and multipliers.
- **Nodes and daemons:** link state, versions, configuration revisions and errors, connected users, certificates, and the health each daemon reports (CPU, memory, swap, disk and network rates, sockets, file descriptors, load).
- **Inventory:** inbounds by protocol, transport and security, hosts, outbounds, rules, plans, administrators, sessions and tokens.
- **Internals:** HTTP requests and latency by route, sign ins, subscription downloads, spec pushes and acknowledgements, quota enforcement, alert and Telegram delivery, backups, imports, WARP, Postgres and the connection pool, Go runtime.

The dashboard is generated: edit `docker/grafana/build_dashboard.py` and run it to rewrite `docker/grafana/dashboards/frostbite.json`.

## What it does
- **Cores:** Xray and sing-box daemons, an **mtproto** daemon (Telegram proxy with a secret per user, fake TLS disguise), a **turnable** daemon that hides tunnels in VK or VK Teams calls (several platforms and destinations per inbound, each open to the squads you pick), a **naive** daemon (NaiveProxy inside Caddy that sends everyone who is not a proxy user on to your real site, with the visitor's address passed on by PROXY protocol or a header), a **trojan** daemon (a native trojan server that, like upstream trojan, sends everyone who is not a user on to your real site, with PROXY protocol, HTTPS, server name, header and per-name, per-ALPN or per-path site controls), a **wireguard** daemon (native userspace WireGuard with embedded sing-box for routing and statistics), plus an **edge** daemon that shares one public port between them by TLS server name and sends everything else to a decoy. The naive, trojan, wireguard and mtproto daemons send their traffic out through an embedded sing-box, so routing rules (geosite, geoip and sniffed protocols included), DNS servers (DoH, DoT and DoQ too) and proxy, chain and WARP outbounds work there the same way they do on the sing-box daemon.
- **Protocols:** VLESS (Reality, XHTTP, WS, gRPC, HTTPUpgrade), VMess, Trojan, Shadowsocks 2022, Hysteria2, TUIC, AnyTLS, Naive, SOCKS/HTTP and WireGuard.
- **Behind your own web server:** the *VLESS + XHTTP behind Caddy* recipe listens on loopback without TLS, and its host tells clients to use TLS on your domain, so the node needs no certificate. Any plaintext inbound can do this through the host's *Client security* setting.
- **Bridges:** relays and chains, with a map of how your servers connect.
- **Certificates:** daemons get and renew Let's Encrypt certificates themselves, and show a self signed stand-in until the real one lands.
- **WARP:** the panel registers a Cloudflare WARP account and cores use it as a WireGuard exit. WARP+ keys are supported.
- **Users:** limits, resets, on-hold, device and IP limits, squads and plans, resellers with user and traffic quotas, CSV/JSON import from Hiddify, Marzban, 3x-ui and Remnawave exports.
- **Subscriptions:** share links, Clash, sing-box and Xray formats, per-client rules and templates, and a user page with QR codes in four languages.
- **Alerts:** Telegram (admin alerts, user alerts and a bot with commands) and signed webhooks.
- **Backups:** download, restore and scheduled, in one json file.

## Remark placeholders
Host remarks, Turnable platform and destination names and custom destination links are templates. Each `{name}` is replaced when a subscription is built. An unknown placeholder is left as written, and the panel refuses to save one it doesn't know.

| Placeholder | Value | Remarks | Tunnel names | Destination links |
|---|---|:-:|:-:|:-:|
| `{node}` | Node name | ✓ | ✓ | ✓ |
| `{country}` | Two letter country code of the node, like `SE` | ✓ | ✓ | ✓ |
| `{flag}` | Flag of the node's country, like 🇸🇪 | ✓ | ✓ | ✓ |
| `{country_name}` | Country name in English, like `Sweden` | ✓ | ✓ | ✓ |
| `{country_name:ru}` | Country name in any language, by its code: `ru`, `zh`, `fa`, `pt-BR` and so on | ✓ | ✓ | ✓ |
| `{inbound}` | Inbound tag | ✓ | ✓ | ✓ |
| `{protocol}` | Protocol, like `vless` | ✓ | ✓ | ✓ |
| `{transport}` | Transport, like `ws` | ✓ | ✓ | ✓ |
| `{security}` | `tls`, `reality` or `none` | ✓ | ✓ | ✓ |
| `{user}` | Username | ✓ | ✓ | ✓ |
| `{host}`, `{port}` | Address and port the app connects to. In destination links, the Turnable app's local port on `127.0.0.1` | ✓ | ✓ | ✓ |
| `{remark}` | Remark of the Turnable inbound's host, with its placeholders filled in |  | ✓ | ✓ |
| `{route}` | Destination id. Not available in platform names |  | ✓ | ✓ |
| `{uuid}`, `{password}` | The user's credentials on the Turnable inbound |  |  | ✓ |
| `{name}` | Destination name, with its placeholders filled in |  |  | ✓ |

Every placeholder except `{flag}` and `{country_name}` accepts `:upper` or `:lower`, like `{protocol:upper}`. An empty remark means `{node} {protocol}`, or `{node} {inbound}` on a Turnable inbound. An empty destination name means `{remark}`, or `{remark} {route}` when the user gets more than one destination. Turnable writes the final names into the client config, so platform names and combined names are filled in per user too. In links, every value except `{host}` and `{port}` is URL-escaped.

In destination names and links, plain placeholders describe the Turnable inbound. Prefix any of them with `@` to take the value from the inbound the destination leads to instead: `{@inbound}` is its tag, `{@remark}` its remark, and `{@node}`, `{@country}`, `{@flag}`, `{@protocol}`, `{@host}` and `{@port}` describe that inbound and its node. An `@` name without a value on the target inbound falls back to the plain one, so `{@remark}` is the tunnel host's remark for destinations that lead nowhere. A Turnable server advertises one gateway, so only the first enabled host of a Turnable inbound is used. `{inbound_remark}` still works as a deprecated alias of `{@remark}`.

## Layout
```
cmd/panel, cmd/agent-xray, cmd/agent-singbox, cmd/agent-mtproto, cmd/agent-turnable, cmd/agent-naive, cmd/agent-trojan, cmd/agent-wireguard
internal/spec      the core-agnostic description of what a daemon runs
internal/core      renderers: spec -> native xray / sing-box config, behind a registry
internal/compose   database state -> one spec per daemon (squads, bridges, system users)
internal/hub       daemon links, spec pushes, usage ingest
internal/api       REST api, subscriptions, user portal
internal/share     share links and subscription formats (links, clash, sing-box, xray)
internal/agent     what every daemon shares; agent/xray and agent/singbox drive one core each
internal/quota     expiry, limits, resets, on-hold activation
internal/notify    webhooks, Telegram alerts and the bot
internal/backup    dump and restore
internal/warp      Cloudflare WARP registration
internal/importer  user lists from other panels
frontend/          the Nuxt app (server rendered, proxies to the panel)
docker/            Prometheus, alert rules and the Grafana dashboard
internal/metrics   Prometheus metrics
node/              the compose file new nodes download
```

## Adding a core
1. `internal/core/<kind>`: a package that registers a `core.Descriptor` (capabilities and a `Render` function).
2. `internal/agent/<kind>`: a `Runtime` that applies a rendered config and reports stats.
3. `cmd/agent-<kind>/main.go`, a target in `Dockerfile.agent` and a profile in `node/docker-compose.yml`.

The forms in the UI come from the spec struct tags, so nothing changes in the frontend.

## Development
```sh
sqlc generate                                   # after touching internal/db/queries or migrations
go test ./...
go run ./cmd/panel                              # needs FROSTBITE_DATABASE_URL
cd frontend && bun install && bun run dev       # proxies /api to :8080
```

The panel image is the API only and `frontend/Dockerfile` builds the web interface. Behind nginx or Caddy for TLS, have the proxy set `X-Real-IP` or `X-Forwarded-For`. Forwarded headers are believed only from trusted proxies, by default loopback and private ranges. A proxy elsewhere, a CDN included, has to be added under **Settings -> Network**, where header names can be changed too.

The **base URL** on the same tab (or `FROSTBITE_PUBLIC_URL`) is where the whole panel lives, and may include a path. A trusted proxy overrides it for its own requests with `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-Prefix`, so mirrors on other domains or paths work without extra settings. Set the **subscription address** only if copied links should point somewhere else than the base URL, and the tab shows an nginx block for that address. A proxy in between must pass these headers on rather than replace them.
A single binary with the UI embedded is still possible: `bun run generate` in `frontend/`, copy `.output/public` into `internal/frontend/dist` and `go build -tags frontend ./cmd/panel` (the static build needs `ssr: false` and no server routes).

Configuration is `FROSTBITE_*` environment variables (or `data/config.json`), see `internal/common/config.go`.

## Releasing

Images are built and published from your machine. It needs Docker with Buildx, Go and bun.

```sh
./release.sh build           # every image for this machine, tagged :dev
./release.sh build panel web # only some of them
./release.sh publish         # check, build amd64 and arm64, push to ghcr.io
```

`publish` reads `GITHUB_TOKEN` from the environment or from `.env`, and wants a clean tree. For a release, bump `VERSION`, commit, run `git tag v$(cat VERSION)`, push both, then publish. That pushes `:X.Y.Z`, `:X.Y`, `:latest` (and `:X` from 1.0 on) and creates the GitHub release. Untagged commits go out as `:edge` and `:sha-<commit>`. `./release.sh help` lists the other settings.

## Things to know
- Behind an edge daemon only Xray, naive and trojan inbounds learn the real client address (PROXY protocol). sing-box dropped support for it, so IP limits and "connected from" are not accurate for those.
- WARP needs UDP to Cloudflare from the node. Some networks block it, in which case registration works but traffic does not flow.
- Automatic certificates use the HTTP-01 challenge, so the domain must point at the node and port 80 must be free there.
- I could not run Docker here, so the Dockerfiles and compose files were written but not built. Everything else was run for real, including the panel, the proxy (HTTP and the daemon websocket), Prometheus and Grafana as plain processes.
- Daemons now reach the panel through the web service, so `FROSTBITE_PANEL_URL` must point at the web address.
- Xray picks up user changes live. sing-box does too for every protocol the panel offers (it reaches into sing-box internals, pinned to one version, and falls back to a restart if anything looks different). A user being added to VMess can fail one handshake at the exact moment of the swap; the client retries. A user who loses access has their open connections on sing-box cut.
- Xray 26 removed `allowInsecure`. Nodes with self signed certificates work for sing-box clients only, so use real certificates for Xray TLS inbounds.
- Without a certificate at the configured path the daemon creates a self signed one so it can start.

## License
GNU General Public License v2.0, see [LICENSE](LICENSE).
