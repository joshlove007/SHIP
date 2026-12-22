# Installation

This guide takes you from nothing to a working SHIP: the container, the reverse proxy, the broker on a domain
controller, and the setup wizard. Budget about half an hour. Every setting mentioned here can be changed later.

**Contents:** [1. Prerequisites](#1-prerequisites) · [2. The compose file](#2-the-compose-file) ·
[3. The reverse proxy](#3-the-reverse-proxy) · [4. The first visit to /setup](#4-the-first-visit-to-setup) ·
[5. Finding the domain controller](#5-finding-the-domain-controller) ·
[6. Installing the broker](#6-installing-the-broker) · [7. The setup wizard](#7-the-setup-wizard) ·
[What's next](#whats-next)

## 1. Prerequisites

- **A Docker host** for the portal, `linux/amd64` or `linux/arm64` (a Synology NAS, a small Linux server, anything with
  Docker Compose).
- **An Active Directory domain controller** you can install a Windows service on, with Windows PowerShell 5.1 (built in)
  or PowerShell 7. On Samba AD or OpenLDAP, or if you can't install anything on a DC, read [ldap.md](https://github.com/joshlove007/SHIP/blob/main/docs/ldap.md)
  instead of section 6.
- **A domain admin account**, once, to install the broker and to finish setup.
- **A reverse proxy with TLS** for the website, for example Synology's built-in one, nginx, Caddy or Traefik, and a DNS
  name such as `ship.example.com`.
- **Network paths:**

  | From | To | Port | Why |
  |---|---|---|---|
  | Browsers | Reverse proxy | 443 | The website |
  | Reverse proxy | Portal | 8091 (container 8080) | The website, with WebSockets |
  | Domain controller | Portal | 8443 | The broker channel. **LAN only, never through the proxy** |
  | Domain controller | github.com | 443 | Downloading the broker (or copy the files over by hand) |
  | Portal | Domain controller | 5986 (or 5985) | Only for **Install it for me** (WinRM) |
  | Portal | Domain controller | 389 | Only to find the DC automatically (a small scan of the browser's LAN, confirmed with an anonymous LDAP read) |

  The DC needs **no inbound** firewall rule for the broker itself: the broker connects out to the portal.

## 2. The compose file

Create a folder for SHIP with a `config` folder in it, and a `compose.yaml`:

```yaml
services:
  ship:
    image: joshlove007/ship:0.1.0-beta.12   # the newest release tag; :latest arrives with 1.0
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

1. Pick the newest version on the [releases page](https://github.com/joshlove007/SHIP/releases) for the `image:` tag.
   Use a release tag rather than `main`: only release images know which broker belongs to them, so only they can install
   it for you.
2. Give the container's user the config folder: `sudo chown 1654:1654 config`.
3. Start it: `docker compose up -d`.
4. Check it's healthy: `docker ps` shows `(healthy)` within a minute, and `docker logs ship` shows a line like
   *SHIP isn't set up yet. Open /setup and enter this setup code: ABCD-EFGH-JKLM (it changes when the container
   restarts)*. Keep that code handy.

Every other container setting (embedding in Organizr, metrics, extra host names, trusted proxies) is in
[deployment.md](https://github.com/joshlove007/SHIP/blob/main/docs/deployment.md).

## 3. The reverse proxy

The proxy terminates TLS and forwards to port 8091. SHIP is a Blazor Server app, so the proxy **must pass WebSockets
through**, and it should send the usual `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` headers. Only
publish the website: never put port 8443 behind the proxy.

By default SHIP believes forwarding headers from loopback and private addresses, which covers a proxy on the same host or
LAN. To use **Admin access** (the console only from your networks) or to skip the setup code from home through the proxy,
SHIP has to know your proxy's exact address: see [Trusting your proxy](#trusting-your-proxy) below.

### Synology DSM

1. **Control Panel › Login Portal › Advanced › Reverse Proxy › Create.**
2. Source: protocol **HTTPS**, hostname `ship.example.com`, port **443**. Destination: protocol **HTTP**, hostname
   `localhost`, port **8091**.
3. **Custom Header › Create › WebSocket**. This adds the `Upgrade` and `Connection` headers SHIP needs.
4. Save, then give the name a certificate under **Control Panel › Security › Certificate › Settings**.

### nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name ship.example.com;
    ssl_certificate     /etc/ssl/ship.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/ship.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8091;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_read_timeout 1h;   # the page keeps one WebSocket open while it's in use
    }
}
```

### Caddy

Caddy passes WebSockets and the forwarding headers on its own:

```caddyfile
ship.example.com {
    reverse_proxy 127.0.0.1:8091
}
```

### Traefik

With Traefik on the same Docker network, route to the container's port 8080 and leave 8443 out of Traefik entirely.
Add labels to the `ship` service (and you can drop the `8091:8080` port mapping):

```yaml
    labels:
      - traefik.enable=true
      - traefik.http.routers.ship.rule=Host(`ship.example.com`)
      - traefik.http.routers.ship.entrypoints=websecure
      - traefik.http.routers.ship.tls.certresolver=letsencrypt
      - traefik.http.services.ship.loadbalancer.server.port=8080
```

### Trusting your proxy

SHIP only vouches for a visitor's address (for Admin access, and for skipping the setup code through a proxy) when the
proxy is listed explicitly:

1. If the proxy runs on the same host, publish the website on the host only: `"127.0.0.1:8091:8080"` instead of
   `"8091:8080"`, so nothing reaches SHIP around the proxy.
2. Open SHIP through the proxy once, then look in `docker logs ship` for event **7603**: it names the address the
   forwarded requests come from.
3. Set that single address, for example `Ship__Hosting__TrustedProxyNetworks__0=172.17.0.1/32`, under `environment:` and
   recreate the container.

## 4. The first visit to /setup

Open `https://ship.example.com/setup`.

**From your home network**, setup opens straight away and says so when both of these are true:

- the browser has a private address SHIP can vouch for: it reaches the portal directly, or through a proxy you listed in
  `TrustedProxyNetworks`;
- the address in the browser names the portal by an IP address, `localhost`, the host of `Ship__Hosting__PublicUrl`, an
  extra host name, or a name you list in `Ship__Setup__TrustedHosts__0` (and so on). Any other name could be a stranger's
  pointed at your LAN, so it needs the code.

So to skip the code through your proxy at `https://ship.example.com`, set `Ship__Hosting__PublicUrl=https://ship.example.com`
(or `Ship__Setup__TrustedHosts__0=ship.example.com`) along with `TrustedProxyNetworks`, and leave
`Ship__Setup__RequireCode` at `Auto`.

![Setup on the home network: no code needed, and the domain controller already found](images/setup-home-network.png)

**Otherwise** (from anywhere else, through a proxy SHIP doesn't trust explicitly, or under a host name it doesn't know)
it asks for the setup code from
`docker logs ship` first. The code changes every time the container restarts.

![Setup asking for the code from the container log](images/setup-code.png)

> If the website port is reachable from the internet without a proxy in front of it, set
> `Ship__Setup__RequireCode=Always` until setup is done, so nobody else can claim your portal. Details are in
> [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#who-needs-the-setup-code).

## 5. Finding the domain controller

As soon as setup opens, SHIP looks for domain controllers: it asks DNS for `_ldap._tcp.dc._msdcs.<domain>` records
(for the container's own domains and any domain you type), and, for a browser on a private network, scans that /24 for
LDAP and confirms each answer is really a domain controller. Each one it finds becomes a card with its name, domain and
address.

1. **Pick your DC's card.** That fills in its name for the next step.
2. Nothing found? Type your domain (for example `corp.example.com`) under **Domain (optional)** and choose
   **Find my domain controller**, or simply type the DC's name in the next step.
3. **Check the name on the card** before you enter a domain admin's password for it.

Under **How should SHIP reach your directory?**, keep **A broker on a domain controller (recommended)**.

## 6. Installing the broker

There are two ways to install the broker. Both run the same installer, pinned to the release your portal image was
built with: it refuses to run if `install-broker.ps1` or `ship-broker.exe` doesn't have the SHA-256 baked into your
image.

| | Install it for me | Paste a command |
|---|---|---|
| You type | The DC's name and a domain admin's username and password, once | Nothing in SHIP; you paste one line into PowerShell on the DC |
| SHIP connects to the DC | Yes, over WinRM (HTTPS 5986 first) | No |
| The password | Held in the portal's memory for that install only, never stored or logged | Never reaches SHIP |
| Best when | WinRM is reachable and you trust this portal now | You'd rather the portal never sees a domain admin's password |

### Option A: Install it for me

![Install it for me: the DC, a domain admin account and the HTTP fallback](images/setup-install-it-for-me.png)

1. Choose **Install it for me**.
2. Check **Domain controller** (filled in from the card), and enter a **Domain admin username** as `DOMAIN\admin` or
   `admin@domain`, and its **Password**.
3. Leave *If HTTPS isn't set up on the DC, use HTTP with encryption* unticked unless you know the DC has no WinRM HTTPS
   listener and you trust the network. [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#let-ship-install-it-for-you-winrm) shows how to create
   an HTTPS listener.
4. Choose **Install the broker**.
5. If the DC's certificate isn't from a CA the container trusts (usual for a home lab), SHIP shows its thumbprint and
   waits. On the DC, run `winrm enumerate winrm/config/listener` and compare the HTTPS listener's
   `CertificateThumbprint`. Only if it matches, choose **It matches, continue**.

   ![SHIP showing the DC's WinRM certificate to confirm](images/setup-confirm-certificate.png)

6. SHIP signs in, runs the installer and shows its output as it goes. When it says the broker is installed, the
   **Broker** card turns to **Connected** within a few seconds.

   ![The installer's output streamed to the setup page](images/setup-install-output.png)

### Option B: Paste a command on the domain controller

1. Choose **I'll paste a command on the domain controller**. SHIP shows a single PowerShell line that works once, for 30
   minutes.

   ![The one-line install command](images/setup-paste-command.png)

2. Check that it downloads from `github.com/joshlove007/SHIP`.
3. On the DC, open PowerShell with **Run as administrator** and paste it. It prints something like this:

   ```text
   SHIP broker installer

   ==> Installing SHIP broker 0.1.0-beta.12
       Downloading https://github.com/joshlove007/SHIP/releases/download/v0.1.0-beta.12/ship-broker.exe

   ==> Checking ship-broker.exe
       SHA-256 matches: 3f9c...e21a
       The GitHub CLI (gh) isn't installed, so the attestation wasn't checked. That check is optional; the SHA-256 check above is what matters.
       Not Authenticode-signed (SHIP has no code-signing certificate yet); the SHA-256 check is what vouches for it.

   ==> Installing the service
       Installed C:\Program Files\SHIP Broker\ship-broker.exe
       Created the SHIP Broker service.
       Starts automatically (delayed) and restarts after a failure.

   ==> Pairing with the SHIP portal
       Paired.

   ==> Starting the broker
       Waiting for the broker to connect to the portal...

   Done. SHIP broker 0.1.0-beta.12 is running and connected to the SHIP portal.
   ```

4. Back on the setup page, the **Broker** card shows **Connected**.

The DC can't reach github.com? Download `ship-broker.exe` and `install-broker.ps1` from the release elsewhere, copy them
over and run the script with `-Source`, as [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#2-install-and-pair-the-broker) shows. Add `-WhatIf`
to any install command to see what it would do without changing anything.

## 7. The setup wizard

Once the broker is paired, the setup page offers **Sign in and finish setting up**. Sign in with your own domain admin
account: the built-in Administrator can never sign in to SHIP (it gets the usual "That username and password didn't
work", see the [FAQ](FAQ.md#why-cant-i-sign-in-as-administrator)), so if it's your only domain admin, add a named account
to Domain Admins first. The wizard at `/setup/wizard` has ten steps; every one explains itself, suggests a sensible
default, and can be skipped with **Do this later**. Each step saves through Settings, with the same checks and audit
events as a change made there.

![The setup page once the broker is paired](images/setup-paired.png)

1. **Sign in.** Done as you arrive.
2. **Admin group.** Who may use Settings and the directory admin console. Domain Admins is a safe start; a smaller group
   such as `SHIP Admins` is better once you've made one. You have to be in the group you pick, so you can't lock yourself
   out, and only a domain administrator can make this first choice.

   ![Choosing the admin group](images/wizard-admin-group.png)

3. **Import from PWM** (optional). Upload `PwmConfiguration.xml`, review every value, then **Import**. The next steps
   start from what you imported. [Migrating from PWM](Migrating-from-PWM.md) covers it.
4. **Sign-in and authenticator.** Whether signing in asks for a code from an authenticator app: never, for everyone who
   has set one up, **required for admins (recommended)**, or required for everyone (with an optional deadline).

   ![Choosing when SHIP asks for an authenticator code](images/wizard-signin-security.png)

5. **Admin access.** From anywhere, or **only from networks I pick (recommended)**. SHIP shows the address it sees for
   you and suggests its /24. This needs `TrustedProxyNetworks` when you're behind a proxy ([above](#trusting-your-proxy)),
   and Settings won't save a list that leaves out the address you're using.

   ![Limiting the console to your own networks](images/wizard-admin-access.png)

6. **Password recovery.** Turn on forgotten passwords, choose how people prove who they are (a code by email, security
   questions, an authenticator app) and which OUs it covers. [Password recovery and registration](Password-Recovery-and-Registration.md)
   explains the choices, including recovery for admins.

   ![Password recovery choices](images/wizard-recovery.png)

7. **Registration.** Whether people can create their own account, where new accounts go (the built-in `CN=Users` is fine
   for a family), the sign-in domain, approval and confirming their recovery email.

   ![Registration choices](images/wizard-registration.png)

8. **Mail.** Your SMTP server, sender and password, used for codes and notices. For Gmail or Microsoft 365 use an app
   password with port 587 and STARTTLS. The password is encrypted on the DC and can't be read back. Use **Send test
   email** once you've saved.

   ![Mail settings](images/wizard-mail.png)

9. **More settings.** Links to everything else in Settings (templates, the helpdesk, stale accounts, family accounts and
   more), for later.

   ![More settings](images/wizard-more.png)

10. **Summary.** What's set up and what's still open. **Finish** takes you to Home.

    ![The summary](images/wizard-summary.png)

Steps you skip stay on a **Finish setting up SHIP** card on Home until they're done (**Hide this** hides it in that
browser), and **Settings › Guided setup** opens the wizard any time.

![The Finish setting up SHIP card on Home](images/home-finish-setup-card.png)

## Using SHIP with a home portal

SHIP works on its own, but if people usually reach it from a home page or dashboard, a few optional settings make the two
feel like one place. All of them are off until you set them, and SHIP never contacts the other app.

- **A way back.** In **Settings › General**, set **Home portal address** (and, if you like, **Home portal name**, which
  defaults to "Home"). SHIP then shows a home button in the top bar (in the account menu on phones) and a **Back to
  Home** button after someone changes or resets their password. It's a plain link that opens in the same tab (the whole
  tab, if SHIP is shown in a frame) and sends no referrer. Use an https address, or plain http only to a private IP
  address such as `http://192.168.1.10:8080`; addresses with a username or password in them are refused. Leave it empty
  for no link.
- **Links into SHIP.** Point the home portal's "Forgot your password?", "Change your password" and "Create an account"
  links at `/forgot`, `/password` and `/register` on SHIP's address, and a profile link at `/me`. These paths, the health
  endpoints and the metric names are a published contract: see
  [integration-contract.md](https://github.com/joshlove007/SHIP/blob/main/docs/integration-contract.md).
- **Opening SHIP.** Open SHIP in a new tab or window rather than inside a frame, so people can see its address on the
  password pages. Embedding only works when the home portal is on the same site as SHIP (for example
  `home.example.com` and `ship.example.com`): SHIP's sign-in cookie isn't sent inside a frame on another site, so people
  couldn't stay signed in there. To embed, allow the portal's origin with `Ship__Hosting__FrameAncestors__0`.
- **Theme.** Everyone picks **System**, **Light** or **Dark** with the theme button in the top bar (in the account menu on
  phones). System, the default, follows the device's setting; the choice is remembered in that browser.
- **Status.** A dashboard or uptime monitor can poll `/healthz/ready`, which answers `200` while the broker is connected
  and `503` when it isn't ([Monitoring](Monitoring.md#health-checks)).

## What's next

- Sign in as an ordinary user and try **My profile**, **Change password** and **Forgot password**.
- [Sign in with Microsoft](Sign-in-with-Microsoft.md), if your users are synced to Entra ID.
- [Helpdesk and delegation](Helpdesk-and-Delegation.md) and [Family accounts](Family-Accounts.md).
- [Monitoring](Monitoring.md), and bookmark [Troubleshooting](Troubleshooting.md).
