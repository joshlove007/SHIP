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

| Setting | Default | Purpose |
|---|---|---|
| `Ship__Hosting__FrameAncestors__N` | none | Origins allowed to show SHIP in a frame |
| `Ship__Hosting__TrustedProxyNetworks__N` | loopback and private ranges | Networks whose `X-Forwarded-*` headers are trusted. If your proxy isn't covered, every visitor appears to come from the proxy, which breaks per-visitor limits such as setup-code throttling |
| `Ship__Hosting__ListenAddress` | all interfaces in Docker, `127.0.0.1` elsewhere | Address the website and broker channel listen on |
| `Ship__Hosting__DataPath` | `/config` | Where keys and settings are stored |
| `Ship__Broker__ChannelPort` | `8443` | TLS port the broker connects to (`0` turns it off) |
| `Ship__Broker__AdvertisedUrl` | none | Broker channel address as seen from the DC; pre-fills the setup page |
| `Ship__EntraSignIn__PublicBaseUrl` | taken from each request | SHIP's public address (`https://passwords.example.com`), for the Entra redirect URI. See [docs/entra.md](docs/entra.md) |
| `Ship__EntraSignIn__ClientSecretFile` | none | A file (Docker secret) with an Entra client secret, if you don't use the certificate SHIP creates |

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
