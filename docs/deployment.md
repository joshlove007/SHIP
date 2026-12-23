# Running the portal

How to run the SHIP portal container: the compose file, the settings you can pass it, health checks, metrics and extra
host names. For a step-by-step first install (reverse proxy, setup page, broker, setup wizard), see the
[Installation](wiki/Installation.md) guide. The broker side is in [broker.md](broker.md). What other apps (a home portal,
a monitor, a dashboard) may rely on is in [integration-contract.md](integration-contract.md).

## The compose file

```yaml
services:
  ship:
    image: joshlove007/ship:1.0.0   # or :latest for the newest release
    container_name: ship
    restart: unless-stopped
    ports:
      - "8091:8080"   # website: put this behind your reverse proxy
      - "8443:8443"   # broker channel: LAN only, never through the proxy
    volumes:
      - ./config:/config
    environment:
      # The time zone dates and times are shown in (UTC if unset)
      - TZ=America/Chicago
      # Optional: allow an Organizr tab (or another site) to embed SHIP
      - Ship__Hosting__FrameAncestors__0=https://homepage.example.com
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

Use a release tag from the [releases page](https://github.com/joshlove007/SHIP/releases). Only an image built from a
release knows which broker belongs to it, so only those offer the one-paste broker install and Install it for me;
`joshlove007/ship:main` follows the main branch and shows the manual steps instead.

The container runs as a non-root user (uid `1654`), so the `config` folder must be writable by that user
(`chown 1654:1654 config`). Put it behind a reverse proxy that terminates TLS and **passes WebSocket connections through**
(on Synology: Login Portal › Reverse Proxy › Custom Header › Create › WebSocket).

Recreating the container for an update, or restarting it or the broker, doesn't sign anyone out: the portal keeps its
cookie keys and the list of sessions in `config`, and the broker keeps the key it signs sessions with in `ticket-key.bin`
on the DC (in direct LDAP mode, `config/keys/ticket-key.bin`). Only the upgrade to the first version that keeps that key
signs everyone out, once. A Forgot password reset or a registration under way keeps working across a restart too. See [Sessions](broker.md#sessions-the-session-ticket-key) for rotating it.

To limit the admin console to your own network (`Admin:AllowedNetworks` in Settings), SHIP has to know exactly which
proxy to believe: publish the website port on the NAS only (`"127.0.0.1:8091:8080"` instead of `"8091:8080"`), open SHIP
through the proxy once, find the address its requests come from in `docker logs ship` (event 7603), and set
`Ship__Hosting__TrustedProxyNetworks__0` to that single address, such as `172.17.0.1/32`.

## Settings

| Setting | Default | Purpose |
|---|---|---|
| `TZ` | UTC | The time zone the portal shows dates and times in, as an IANA name such as `America/Chicago`. The log says which zone it uses at startup (event 3050), or warns that it doesn't know the name and uses UTC (3051) |
| `Ship__Hosting__FrameAncestors__N` | none | Origins allowed to show SHIP in a frame, besides the home portals paired in Settings, Docking (see [Show SHIP inside HomePort](wiki/Show-SHIP-inside-HomePort.md)). They get the framed layout but no Dock messages |
| `Ship__Hosting__FrameScope` | `All` | `SelfService` keeps the admin console and the helpdesk (and with them password resets for others, new and copied users, kids' accounts and Settings) out of every frame, whatever a pairing allows. Password pages show only in a paired host allowed "Account and password pages". The setup wizard, Delegate control, BitLocker key search, importing users and the Settings that change trust show only in a paired host where everything works ("Everything works inside", never with `SelfService`); pairing is never framed |
| `Ship__Hosting__TrustedProxyNetworks__N` | loopback and private ranges | Networks whose `X-Forwarded-*` headers are trusted. If your proxy isn't covered, every visitor appears to come from the proxy, which breaks per-visitor limits such as setup-code throttling. Set it to your reverse proxy's exact address (for example `172.17.0.1/32`) to use `Admin:AllowedNetworks`: only an explicit list lets SHIP vouch for a visitor's address. Ranges are read strictly (plain decimal, starting at the range's first address); anything else stops the portal starting. See [broker.md](broker.md#admin-the-directory-admin-console) ("Only from your network") |
| `Ship__Hosting__PublicUrl` | none | SHIP's canonical address, such as `https://ship.example.com`, which extra host names redirect to. When it's https, cookies for its host are Secure and use the `__Host-` prefix even if the proxy doesn't say the request came in over https (see [Cookies](#cookies)) |
| `Ship__Hosting__HostRedirects__<host>` | none | An extra host name and the path on `PublicUrl` it redirects to, for example `Ship__Hosting__HostRedirects__ad.example.com=/admin`. See [Extra host names](#extra-host-names) |
| `Ship__Hosting__ListenAddress` | all interfaces in Docker, `127.0.0.1` elsewhere | Address the website and broker channel listen on |
| `Ship__Hosting__DataPath` | `/config` | Where keys and settings are stored |
| `Ship__Broker__ChannelPort` | `8443` | TLS port the broker connects to (`0` turns it off) |
| `Ship__Broker__AdvertisedUrl` | none | Broker channel address as seen from the DC; pre-fills the setup page |
| `Ship__EntraSignIn__PublicBaseUrl` | taken from each request | SHIP's public address (`https://passwords.example.com`), for the Entra redirect URI. See [entra.md](entra.md) |
| `Ship__EntraSignIn__ClientSecretFile` | none | A file (Docker secret) with an Entra client secret, if you don't use the certificate SHIP creates (Settings › Sign in with Microsoft) |
| `Ship__Metrics__Enabled` | `false` | Serve Prometheus metrics at `/metrics`. See [Metrics](#metrics) |
| `Ship__Metrics__TokenFile` | `/run/secrets/ship_metrics_token` if it exists | A file with the bearer token Prometheus must send |
| `Ship__Metrics__AllowedNetworks__N` | none | Address ranges that may read `/metrics` directly (never through the reverse proxy) |

## Cookies

Every cookie SHIP sets is host-only (no `Domain`) and at least `SameSite=Lax`. Over https they're also `Secure`: when the
request came in over https (as a trusted proxy's `X-Forwarded-Proto` says), or it's for `PublicUrl`'s host when that's
https. Then the ones that hold a session or a sign-in step also get the **`__Host-` prefix**. A browser only accepts a
`__Host-` cookie from SHIP's own host, `Secure`, with `Path=/` and no `Domain`, so another app on a sibling host (HomePort
at `homeport.example.com` next to `ship.example.com`, say) can't plant one for SHIP ("cookie tossing"). Browsers refuse the
prefix over plain http (the LAN address while the proxy is down, local development), so there they keep their plain names.

| Over https | Over plain http | What it holds |
|---|---|---|
| `__Host-ship.session` | `ship.session` | The session: the broker's ticket, encrypted and HttpOnly, for up to 8 hours |
| `__Host-ship.signin2` | `ship.signin2` | A sign-in waiting for its authenticator code, up to 10 minutes |
| `__Host-ship.entra` | `ship.entra` (path `/auth/entra`) | A Sign in with Microsoft under way, up to 10 minutes |
| `__Host-ship.antiforgery` | `ship.antiforgery` | The antiforgery token for SHIP's forms |
| `ship.browser` | the same | Which accounts signed in with this browser (hashes, encrypted), for new-sign-in notices; 400 days |
| `ship-theme`, `ship-theme-system` | the same | Light or dark, chosen or the device's (the page's script sets them too) |
| `ship_setup_hidden` | the same | "Hide this" on Home's setup card |

Over https SHIP ignores the first four under their plain names: such a cookie is an old one or a planted one. The last
ones keep their names: renaming `ship.browser` would make every browser look new once and send everyone a new-sign-in
notice, and a planted one can't be forged (it's encrypted) and only decides whether a notice goes out; the theme and
setup-card cookies are preferences, trusted for nothing.

**Upgrading to the version with `__Host-` cookies signs everyone out once** (over https): their session cookie has the old
name, which SHIP no longer reads there. People just sign in again. A sign-in page or form left open across the upgrade
needs a reload, as its antiforgery cookie changed name too.

## Health checks

Two anonymous plain-text endpoints on the website port, for Docker and for uptime monitors. Neither is rate-limited,
neither depends on `Admin:AllowedNetworks` or extra host names, and both answer `Cache-Control: no-store`.

| Path | Answers |
|---|---|
| `/healthz` | Liveness: `200 Healthy` while the portal runs. The image's `HEALTHCHECK` uses it (the app checks itself with `--healthcheck`, since the image has no shell or curl) to mark the container healthy or unhealthy |
| `/healthz/ready` | Readiness: `200 ready` while a broker is connected (or direct LDAP mode serves the portal), otherwise `503 not ready: broker not connected`. The same signal as the `ship_broker_connected` metric, without turning metrics on |

Docker only reports an unhealthy container; `restart: unless-stopped` restarts it when it exits, not when its health
check fails. Restarting an unhealthy container takes something that watches the health status (Swarm, an orchestrator,
or a tool such as autoheal).

`/healthz/ready` is a connection signal, not an end-to-end test: it says a broker is connected, or that direct LDAP mode
is running, without trying a sign-in or reaching the directory. In direct LDAP mode it stays at `200` while the LDAP
server itself is down. Point Uptime Kuma, a dashboard or a load balancer at it to see when the broker drops away (a DC
reboot, a lost pairing), and keep Docker's health check on `/healthz`: a broker that's down is no reason to restart the
portal.

## Metrics

SHIP can serve [Prometheus](https://prometheus.io) metrics at `/metrics` on the website port. It's off by default, and
turning it on isn't enough: `/metrics` only exists once it's protected by a bearer token, a list of networks, or both
(then both are needed). Without either, or with a token file that can't be read, it stays off and the log says why
(event 8311).

- **Token:** put at least 16 characters of letters, digits and `-._~+/=` in a Docker secret named `ship_metrics_token`
  (SHIP reads `/run/secrets/ship_metrics_token`), or in any file named by `Ship__Metrics__TokenFile`. Prometheus sends it
  as `Authorization: Bearer <token>` (`authorization: { credentials_file: ... }` in its scrape config).
- **Networks:** `Ship__Metrics__AllowedNetworks__0=172.18.0.5/32` lets the Prometheus container at that address scrape
  SHIP directly. Name single addresses, not a whole Docker network: Docker hands some outside connections to the container
  from the network's gateway (`172.18.0.1`) without saying so (the userland proxy, IPv6 clients on an IPv4 network, rootless
  Docker), and a range with the gateway in it would let them in. A request that came through a reverse proxy (any
  `X-Forwarded-*`, `Forwarded`, `X-Real-IP` or `Via` header) never counts as from an allowed network. When in doubt, use
  the token, alone or with the networks.

The metrics count what the portal sees: sign-ins (`ship_sign_ins_total` by `method` password, entra or authenticator, and
`outcome` success, next_step, refused, throttled or error, where error is no answer or a check the broker couldn't make,
such as Microsoft's signing keys or the password rules being unavailable), forgotten password proofs
(`ship_recoveries_total` by `method` email_code, push_code, questions or authenticator) and resets (`ship_recovery_resets_total`), self-registrations
(`ship_registrations_total`), bot check proofs (`ship_bot_checks_total` by `form` and `result` solved or refused), whether
the broker is connected (`ship_broker_connected`), how long it takes to answer (`ship_broker_request_duration_seconds`,
a histogram) and how often it doesn't (`ship_broker_requests_unanswered_total`), and live sessions
(`ship_active_sessions`). The broker adds what only it sees, asked for at most every 15 seconds: emails and push messages
sent or failed (`ship_mail_sends_total`, `ship_push_sends_total` by `outcome`) and audit events it forwarded to syslog or
dropped (`ship_audit_events_forwarded_total`, `ship_audit_events_dropped_total`); `ship_broker_counters_available` is 0
while it can't. Labels only ever take the values listed here: never usernames, addresses or anything from a request.
[grafana-dashboard.json](grafana-dashboard.json) is a small Grafana dashboard for them.

```yaml
    environment:
      - Ship__Metrics__Enabled=true
    secrets:
      - ship_metrics_token
secrets:
  ship_metrics_token:
    file: ./ship_metrics_token.txt
```

## Extra host names

You can give SHIP more than one name, for example to keep the addresses people already know from PWM and LDAP Account
Manager. Pick one canonical address and map each extra name to a page on it:

```yaml
    environment:
      - Ship__Hosting__PublicUrl=https://ship.example.com
      - Ship__Hosting__HostRedirects__ad.example.com=/admin
      - Ship__Hosting__HostRedirects__passwordreset.example.com=/
```

A request for `ad.example.com` (any path) is redirected (302) to `https://ship.example.com/admin`, keeping the query
string when it's short plain text; the path always comes from this list, so the redirects can't be pointed anywhere else.
Requests for any other host name are served as usual, and SHIP refuses to start when a name or path doesn't look right
(a path must start with `/`, with no scheme, host or query string). Behind a reverse proxy SHIP sees the name the browser
used through `X-Forwarded-Host`, which it only reads from `TrustedProxyNetworks`.

On Synology (Control Panel › Login Portal › Advanced › Reverse Proxy), create one rule per host name, all pointing at the same container:

| Source (HTTPS, port 443) | Destination (HTTP) |
|---|---|
| `ship.example.com` | `localhost:8091` |
| `ad.example.com` | `localhost:8091` |
| `passwordreset.example.com` | `localhost:8091` |

Add the WebSocket custom header to the canonical rule (the extra names only ever redirect), and give each name a
certificate (Control Panel › Security › Certificate, or one certificate with all the names).
