<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/branding/ship-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/branding/ship-logo-light.svg">
    <img alt="SHIP: Self-Hosted Identity Portal" src="docs/branding/ship-logo-light.svg" width="420">
  </picture>
</h1>

SHIP is a modern web portal for Active Directory. Users can reset a forgotten password, change their password and keep
their profile and photo up to date. Admins get the things they'd normally do in **Active Directory Users and Computers**,
in the browser. It's built to replace [PWM](https://github.com/pwm-project/pwm) and
[LDAP Account Manager](https://github.com/LDAPAccountManager/lam) in a homelab or small business.

**The main difference: the web container stores no credential that can change your directory.** Password resets, account
creation and admin actions are carried out by a small broker service on a domain controller. The broker checks proof from
the person asking before it acts, and runs admin actions *as that admin*, so AD's own permissions apply. See
[docs/architecture.md](docs/architecture.md) for how it works and why.

> **Status:** early development. Signing in through the broker and viewing your own profile work; self-service password
> reset, profile editing and the admin console are being built. Don't point it at production yet.

## Features (planned for 1.0)

- **Self-service:** forgotten password with a one-time code, change password with a live policy checklist, profile and photo
  editing, and new account registration with optional email verification and admin approval
- **Directory console:** users, groups, computers and OUs: create, edit, move, delete, enable/disable, unlock, reset
  password, group membership, photos and an advanced attribute editor
- **People search** with photos
- **Sign-in** with AD credentials or Microsoft Entra ID (accounts synced with Entra Connect)
- **Guided setup** that installs the broker on your domain controller for you
- Light and dark mode, mobile friendly, and can be embedded as a tab in [Organizr](https://github.com/causefx/Organizr)

## Running the portal

```yaml
services:
  ship:
    image: joshlove007/ship:latest   # the newest release; :main follows the main branch
    container_name: ship
    restart: unless-stopped
    ports:
      - "8091:8080"   # website: put this behind your reverse proxy
      - "8443:8443"   # broker channel: LAN only, never through the proxy
    volumes:
      - ./config:/config
    environment:
      # Optional: allow an Organizr tab (or another site) to embed SHIP
      - Ship__Hosting__FrameAncestors__0=https://homepage.example.com
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

The container runs as a non-root user (uid `1654`), so the `config` folder must be writable by that user
(`chown 1654:1654 config`). Put it behind a reverse proxy that terminates TLS and **passes WebSocket connections through**
(on Synology: Login Portal › Reverse Proxy › Custom Header › Create › WebSocket).

To limit the admin console to your own network (`Admin:AllowedNetworks` in Settings), SHIP has to know exactly which
proxy to believe: publish the website port on the NAS only (`"127.0.0.1:8091:8080"` instead of `"8091:8080"`), open SHIP
through the proxy once, find the address its requests come from in `docker logs ship` (event 7603), and set
`Ship__Hosting__TrustedProxyNetworks__0` to that single address, such as `172.17.0.1/32`.

| Setting | Default | Purpose |
|---|---|---|
| `Ship__Hosting__FrameAncestors__N` | none | Origins allowed to show SHIP in a frame |
| `Ship__Hosting__TrustedProxyNetworks__N` | loopback and private ranges | Networks whose `X-Forwarded-*` headers are trusted. If your proxy isn't covered, every visitor appears to come from the proxy, which breaks per-visitor limits such as setup-code throttling. Set it to your reverse proxy's exact address (for example `172.17.0.1/32`) to use `Admin:AllowedNetworks`: only an explicit list lets SHIP vouch for a visitor's address. Ranges are read strictly (plain decimal, starting at the range's first address); anything else stops the portal starting. See [docs/broker.md](docs/broker.md#admin-the-directory-admin-console) ("Only from your network") |
| `Ship__Hosting__PublicUrl` | none | SHIP's canonical address, such as `https://ship.example.com`, which extra host names redirect to |
| `Ship__Hosting__HostRedirects__<host>` | none | An extra host name and the path on `PublicUrl` it redirects to, for example `Ship__Hosting__HostRedirects__ad.example.com=/admin`. See [Extra host names](#extra-host-names) |
| `Ship__Hosting__ListenAddress` | all interfaces in Docker, `127.0.0.1` elsewhere | Address the website and broker channel listen on |
| `Ship__Hosting__DataPath` | `/config` | Where keys and settings are stored |
| `Ship__Broker__ChannelPort` | `8443` | TLS port the broker connects to (`0` turns it off) |
| `Ship__Broker__AdvertisedUrl` | none | Broker channel address as seen from the DC; pre-fills the setup page |
| `Ship__EntraSignIn__PublicBaseUrl` | taken from each request | SHIP's public address (`https://passwords.example.com`), for the Entra redirect URI. See [docs/entra.md](docs/entra.md) |
| `Ship__EntraSignIn__ClientSecretFile` | none | A file (Docker secret) with an Entra client secret, if you don't use the certificate SHIP creates |
| `Ship__Metrics__Enabled` | `false` | Serve Prometheus metrics at `/metrics`. See [Metrics](#metrics) |
| `Ship__Metrics__TokenFile` | `/run/secrets/ship_metrics_token` if it exists | A file with the bearer token Prometheus must send |
| `Ship__Metrics__AllowedNetworks__N` | none | Address ranges that may read `/metrics` directly (never through the reverse proxy) |

### Metrics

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
[docs/grafana-dashboard.json](docs/grafana-dashboard.json) is a small Grafana dashboard for them.

```yaml
    environment:
      - Ship__Metrics__Enabled=true
    secrets:
      - ship_metrics_token
secrets:
  ship_metrics_token:
    file: ./ship_metrics_token.txt
```

### Extra host names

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

## First-time setup

1. Start the container and read the setup code from its log: `docker logs ship`.
2. Open `/setup`, enter the code, and create a pairing command.
3. Paste the command it shows into PowerShell (Run as administrator) on a domain controller. It downloads the broker that
   matches your portal, checks its hash, installs the service and pairs it. See [docs/broker.md](docs/broker.md).
4. Optional: set up Sign in with Microsoft. See [docs/entra.md](docs/entra.md).

Can't install a service on a domain controller, or use Samba AD or OpenLDAP? Setup also offers **direct LDAP**, where the
portal connects to the directory itself with a service account. It's simpler, but the container then holds a directory
password; [docs/ldap.md](docs/ldap.md) explains the trade-off and the rights to delegate.

## Building

Requires the .NET 11 SDK.

```bash
dotnet build Ship.slnx
dotnet test --solution Ship.slnx
docker build -f docker/Dockerfile -t ship:dev .
```

## Contributing

See [docs/development.md](docs/development.md) for the project layout and the rules every change follows.


`main` only changes through pull requests. Every pull request is reviewed by Copilot and needs the `Build`, `Docker image`
and `Owner approval` checks to pass. Please report security issues privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
