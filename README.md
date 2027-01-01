<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/branding/ship-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/branding/ship-logo-light.svg">
    <img alt="SHIP: Self-Hosted Identity Portal" src="docs/branding/ship-logo-light.svg" width="420">
  </picture>
</h1>

<p align="center">
  <b>Self-service passwords and a modern web console for Active Directory, with no directory credentials in the container.</b>
</p>

<p align="center">
  <a href="https://github.com/joshlove007/SHIP/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/joshlove007/SHIP/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/joshlove007/SHIP/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/joshlove007/SHIP?sort=semver&label=release"></a>
  <a href="https://hub.docker.com/r/joshlove007/ship"><img alt="Docker pulls" src="https://img.shields.io/docker/pulls/joshlove007/ship"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/github/license/joshlove007/SHIP"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="https://github.com/joshlove007/SHIP/wiki">Wiki</a> ·
  <a href="#documentation">Docs</a>
</p>

<p align="center">
  <img src="docs/screenshots/admin-user-lockout.png" alt="A user's page in the SHIP admin console, showing a lockout card with Unlock and Find where the lockouts come from" width="900">
</p>

SHIP lets people reset a forgotten password, change it, and keep their profile up to date, and gives admins what they
reach for in **Active Directory Users and Computers**, in the browser and on a phone. It replaces
[PWM](https://github.com/pwm-project/pwm) and [LDAP Account Manager](https://github.com/LDAPAccountManager/lam) for
homelabs, families and small businesses.

> **Status: 1.0.** SHIP 1.0.0 is released and runs a real household's domain.
> See [Releases](https://github.com/joshlove007/SHIP/releases) for what's new; `:latest` is always the newest release.

## Why SHIP

Most password portals keep a privileged directory account in the web app's config, often encrypted with a key stored
right next to it. Whoever takes over the web server takes over the directory. SHIP is built so that doesn't happen:

- **No directory credentials in the container.** The portal holds nothing that can change Active Directory on its own.
- **A broker on the domain controller does the work.** A small Windows service checks proof from the person asking
  (their password, a Microsoft Entra sign-in, a one-time code it sent) before it acts, and acts **as that person** through
  Windows S4U, so AD's own permissions decide. If an admin couldn't do it in ADUC, they can't do it in SHIP.
- **Fail closed.** Anything missing, unreadable or ambiguous is refused, anonymous pages give the same answer whether an
  account exists or not, and a broken policy section never falls back to something looser.

```mermaid
flowchart LR
    U[Browser] -- HTTPS --> R[Reverse proxy]
    R --> P["SHIP portal (Docker)<br/>no directory credentials"]
    B["SHIP broker<br/>Windows service on a DC"] -- "outbound mutual TLS,<br/>both keys pinned" --> P
    B -- "acts as the signed-in user (S4U)<br/>after checking their proof" --> AD[(Active Directory)]
```

Can't install a service on a DC, or run Samba AD or OpenLDAP? **Direct LDAP mode** connects with a least-privilege
service account instead; [docs/ldap.md](docs/ldap.md) spells out the trade-off. It also has no single sign-on for other
apps, which needs a broker.

## Features

<table>
<tr><td valign="top" width="50%">

**Self-service**
- Sign in with an AD password or **Microsoft Entra ID**, plus an **authenticator app** (TOTP) with recovery codes
- **Forgot password** with a code by email or push, security questions or an authenticator app, combined by recovery
  profiles (even for admins, when you allow it); **unlock only** when you still know your password; **forgot username** too
- **Change password** with a live checklist, a strength meter and a breached-password check (Have I Been Pwned,
  k-anonymity, or an offline file)
- **Create an account** with email confirmation and optional admin approval
- **My profile**: contact details, photo, recovery email and push channels confirmed by code, and every place you're
  signed in, with sign out
- **App tiles** on Home, **People** search with photos and an org chart, and "Wasn't me" links in security emails

</td><td valign="top">

**Admin console**
- Users, groups, computers and OUs with a tree browser, **templates and wizards** for new objects, copy, rename, move
  and safe delete
- Account and Organization tabs, an **All attributes** editor, a reset dialog with a receipt, unlock, enable and disable
- **LAPS** passwords and **BitLocker** recovery keys, with audited reveals
- **Saved queries and bulk actions** with a dry run, CSV and LDIF export, CSV import
- **AD Recycle Bin**, **fine-grained password policies**, per-attribute **History** and an **Activity** log
- **Permissions** tab and a **Delegate control** wizard, sign-ins across every DC and a **lockout source finder**
- **Stale accounts** with scheduled cleanup, **Reports**, a **Ctrl+K command palette** and pins

</td></tr>
<tr><td valign="top">

**Family**
- Kids' accounts in their own OUs, linked to their parents
- **My family** for parents: last sign-in, a new password (with a passphrase suggestion), pause, and more time
- Named schedules written to `logonHours`, and optional **bedtime** for apps that ignore sign-in hours

**Helpdesk**
- A helpdesk page for a group you choose, limited to the OUs you choose
- **Check the caller first** (an emailed code, their authenticator app or their security questions), then reset, unlock,
  clear questions or reset the authenticator, or send a **set-password link**

</td><td valign="top">

**Security**
- Pinned mutual TLS between portal and broker, opened by the broker (no inbound firewall rule on the DC)
- A recent sign-in for sensitive actions, authenticator apps you can require for admins, and the console limited to
  networks you choose
- Password rules on top of AD's, a proof-of-work bot check instead of a CAPTCHA service, security notices by email or push
- Every action recorded in the DC's event log, and optionally forwarded to syslog

**Operations**
- One `docker compose` file; a **setup wizard** that finds your DC and **installs the broker for you** over WinRM
- Hash-pinned broker releases with GitHub attestations, and an update notice when the broker falls behind
- **Settings** UI with search, **Import from PWM**, export and import of SHIP's own settings (without passwords, keys or client secrets), editable **email templates**, push via ntfy, Gotify, Pushover,
  Telegram or Signal
- **Prometheus metrics**, light and dark mode, installable as an app, embeddable in Organizr

</td></tr>
</table>

## What SHIP doesn't do

Worth knowing before you pick it:

- **One domain.** A SHIP install serves a single domain through a single broker: no multiple domains or forests, no
  accounts from trusted domains, and no standby broker.
- **Single sign-on needs a broker.** Signing in to other apps with SHIP (OpenID Connect) isn't offered in direct LDAP
  mode, which also manages users only.
- **"Push" isn't tap-to-approve.** Through ntfy, Gotify, Pushover, Telegram or Signal, SHIP sends a one-time code you
  type in, or a security notice. It has no approve or deny prompt, and pushed codes aren't a second factor at sign-in.
- **No passkeys or security keys yet.** The second factor is an authenticator app (or Microsoft Entra's MFA).

## Screenshots

All screenshots come from SHIP's development harness with made-up data.

| | | |
|:-:|:-:|:-:|
| [<img src="docs/screenshots/home.png" alt="Home with app tiles" width="280">](docs/screenshots/home.png)<br>Home and app tiles | [<img src="docs/screenshots/my-profile.png" alt="My profile" width="280">](docs/screenshots/my-profile.png)<br>My profile | [<img src="docs/screenshots/change-password.png" alt="Change password with the live checklist" width="280">](docs/screenshots/change-password.png)<br>Change password |
| [<img src="docs/screenshots/sign-in-light.png" alt="Sign in, light" width="280">](docs/screenshots/sign-in-light.png)<br>Sign in | [<img src="docs/screenshots/sign-in-dark.png" alt="Sign in, dark" width="280">](docs/screenshots/sign-in-dark.png)<br>Dark mode | [<img src="docs/screenshots/forgot-password.png" alt="Forgot password" width="280">](docs/screenshots/forgot-password.png)<br>Forgot password |
| [<img src="docs/screenshots/register.png" alt="Create an account" width="280">](docs/screenshots/register.png)<br>Create an account | [<img src="docs/screenshots/admin-users.png" alt="Users in the admin console" width="280">](docs/screenshots/admin-users.png)<br>Users | [<img src="docs/screenshots/admin-reset-password.png" alt="Reset password receipt" width="280">](docs/screenshots/admin-reset-password.png)<br>Reset password |
| [<img src="docs/screenshots/admin-browse.png" alt="Browse with the OU tree" width="280">](docs/screenshots/admin-browse.png)<br>Browse | [<img src="docs/screenshots/command-palette.png" alt="Command palette" width="280">](docs/screenshots/command-palette.png)<br>Command palette | [<img src="docs/screenshots/reports.png" alt="Reports" width="280">](docs/screenshots/reports.png)<br>Reports |
| [<img src="docs/screenshots/settings-search.png" alt="Settings with search" width="280">](docs/screenshots/settings-search.png)<br>Settings | [<img src="docs/screenshots/setup-wizard.png" alt="Setup wizard" width="280">](docs/screenshots/setup-wizard.png)<br>Setup wizard | [<img src="docs/screenshots/helpdesk.png" alt="Helpdesk" width="280">](docs/screenshots/helpdesk.png)<br>Helpdesk |
| [<img src="docs/screenshots/my-family.png" alt="My family" width="280">](docs/screenshots/my-family.png)<br>My family | [<img src="docs/screenshots/admin-user-lockout.png" alt="A locked-out user" width="280">](docs/screenshots/admin-user-lockout.png)<br>A locked-out user | |

<details>
<summary><b>On a phone</b></summary>

<p>
  <img src="docs/screenshots/phone-sign-in.png" alt="Sign in on a phone" width="240">
  <img src="docs/screenshots/phone-home-dark.png" alt="Home on a phone, dark mode" width="240">
  <img src="docs/screenshots/phone-admin-user.png" alt="A user's page on a phone" width="240">
</p>

</details>

## Quick start

You need a Docker host, an Active Directory domain controller you can install a Windows service on, and a reverse proxy
with TLS for the website.

1. **Run the portal.**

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
       read_only: true
       tmpfs:
         - /tmp
       cap_drop: [ALL]
       security_opt:
         - no-new-privileges:true
   ```

   `chown 1654:1654 config` first (the container runs as that user), then `docker compose up -d`. Point your reverse
   proxy at port 8091 and let it pass WebSockets through.
2. **Open `/setup`** and enter the setup code from `docker logs ship`. A browser on your home network can skip the code
   when it reaches SHIP directly, or through a proxy listed in `Ship__Hosting__TrustedProxyNetworks` under a host name
   SHIP knows ([details](https://github.com/joshlove007/SHIP/wiki/Installation#4-the-first-visit-to-setup)).
3. **Install the broker.** Pick the domain controller SHIP found, then choose **Install it for me** (a domain admin
   account typed once, used over WinRM and never stored) or paste one PowerShell command on the DC. Either way the
   installer checks the release's SHA-256 before it runs anything.
4. **Finish setting up.** Sign in with your own domain admin account (the built-in Administrator can't sign in to SHIP),
   and the setup wizard walks through the admin group, importing from PWM, sign-in and authenticator apps, admin access,
   password recovery, registration and mail.

What the broker needs: Windows PowerShell 5.1 or PowerShell 7 to install it, outbound HTTPS to github.com for the download (or copy the files
over), and a route from the DC to the portal's channel port (8443). The DC needs no inbound firewall rule.

The [Installation guide](https://github.com/joshlove007/SHIP/wiki/Installation) in the wiki has every step with
screenshots, including reverse proxy examples for Synology, nginx, Caddy and Traefik.
[docs/deployment.md](docs/deployment.md) lists every container setting, metrics and extra host names.

## Compared with PWM and LAM

| | SHIP | PWM | LDAP Account Manager |
|---|---|---|---|
| Directory credential on the web server | **None** with the broker (one service account in direct LDAP mode) | An LDAP proxy account in its configuration | Admins sign in with their own LDAP password; LAM Pro's self-service uses a stored account |
| Self-service password reset | Email or push codes, security questions, authenticator apps, per-group recovery profiles | Yes | In LAM Pro |
| Admin console | ADUC-style, for Active Directory, acting as the signed-in admin | Helpdesk only | Yes, for many LDAP schemas |
| Family accounts and sign-in schedules | Yes | No | No |
| Directories | Active Directory (broker); AD, Samba AD and OpenLDAP (direct LDAP) | Any LDAP | Any LDAP |
| Moving over | Imports `PwmConfiguration.xml`; extra host names keep old addresses working | n/a | n/a |

PWM and LAM support far more LDAP directories and schemas; SHIP focuses on doing Active Directory well. The comparison
reflects each project's public documentation; corrections are welcome.

## Documentation

| | |
|---|---|
| [Wiki](https://github.com/joshlove007/SHIP/wiki) | Step-by-step guides: installation, upgrading, Entra sign-in, recovery, helpdesk, family accounts, troubleshooting |
| [docs/deployment.md](docs/deployment.md) | The container: compose file, settings, health checks, metrics, extra host names |
| [docs/integration-contract.md](docs/integration-contract.md) | What other apps may rely on: public paths, health endpoints and metric names |
| [docs/architecture.md](docs/architecture.md) | How SHIP works and why the broker exists |
| [docs/broker.md](docs/broker.md) | Installing, upgrading and uninstalling the broker, every policy setting and event ID |
| [docs/entra.md](docs/entra.md) | Sign in with Microsoft Entra ID |
| [docs/ldap.md](docs/ldap.md) | Direct LDAP mode for Samba AD, OpenLDAP or no broker |
| [docs/development.md](docs/development.md) | Project layout, conventions and the dev harness |
| [docs/ideas.md](docs/ideas.md) and [TODO.md](TODO.md) | What's next |

## Security

SHIP manages passwords, so security reports are very welcome. Please report them privately as described in
[SECURITY.md](SECURITY.md), never in a public issue.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build and test SHIP, how pull
requests are reviewed, and the commit style.

## License

[Apache License 2.0](LICENSE). SHIP includes the [Public Suffix List](https://publicsuffix.org) (MPL 2.0, see
[NOTICE](NOTICE)), which the pairing page uses to tell whether a home portal is on SHIP's own site. It is checked in, never
fetched at run time. To update it, replace `src/Ship.Core/Dock/public_suffix_list.dat` with
https://publicsuffix.org/list/public_suffix_list.dat and change the SHA-256 pinned in `PublicSuffixesTests`.
