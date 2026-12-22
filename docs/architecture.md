# SHIP architecture

SHIP (Self-Hosted Identity Portal) is a web front end for Active Directory: self-service password reset and
profile editing for users, and an ADUC-style console for admins. It replaces PWM and LDAP Account Manager.

The design goal is simple to state: **the web-facing container holds nothing that can change Active Directory on
its own.** Everything that changes AD goes through a small broker service on a domain controller. The broker checks
proof from the person asking (a password, an Entra sign-in, or a one-time code the broker sent) before it acts.

```
 Browser ──HTTPS──> reverse proxy ──> SHIP Portal (Linux container)
                                         ▲   no AD credentials, no secret backups
                                         │   mutual TLS, pinned keys
                                         │   (connection opened BY the broker)
                                      SHIP Broker (Windows service on the DC)
                                         │   acts as the signed-in user (S4U), or as itself
                                         ▼   (LocalSystem) for anonymous flows, within policy.json
                                  Active Directory
```

## Components

| Component | Runs on | Job |
|---|---|---|
| `Ship.Portal` | Docker (Linux, non-root, read-only root filesystem) | UI, sessions, setup wizard, admin console, rate limiting |
| `Ship.Broker` | Windows service on a DC (`LocalSystem`) | Verifies proof, performs directory operations, sends one-time codes, writes the audit log |
| `Ship.Channel` | both | The broker channel and the messages exchanged over it |
| `Ship.Broker.Core` | broker (tested in CI) | The broker's decisions: who may do what, checked before anything reaches AD |
| `Ship.Core` | both | Shared rules: account naming, password policy checks, form definitions |
| `Ship.Ldap` | portal, direct LDAP mode only | The directory over plain LDAP, so the portal can run Ship.Broker.Core itself when there's no broker ([ldap.md](ldap.md)) |

## Why not just store the password more cleverly?

Anything a process can use without a human present, root on the same host can use too. Root can read process memory,
attach a debugger, dump the heap, replace the binary, or simply call the app's API. Encrypting or obfuscating the
secret only moves the key. Real isolation needs hardware (a TPM-sealed key or an SGX/SEV enclave), and a Synology
DS920+ has neither in a usable form.

So SHIP removes the powerful credential from the web host instead of hiding it:

- A file thief, a leaked backup or a stolen image gets nothing useful.
- Code execution in the portal (the realistic attack on any internet-facing app) lets an attacker *ask* the broker for
  things, but every request still needs proof the attacker doesn't have.
- Caveat: if the DC itself runs as a VM on the same host, root on that host can still reach the DC's disk. Moving the DC
  (or adding a second DC elsewhere) is the fix for that, and is outside SHIP.

## Who does what in AD

| Flow | Proof the broker checks | Acts as |
|---|---|---|
| Sign-in | AD password (broker validates it), or an Entra ID token (signature, tenant, audience, expiry, nonce, `onprem_sid`; see below), then a code from the account's authenticator app when the policy asks for one | n/a, the broker issues a signed session ticket |
| Change own password | Session ticket + current password | the user |
| Update own profile and photo | Session ticket | the user; attributes the user may not write themselves come from a configurable allow-list and are written by the broker (LocalSystem on the DC), limited by that list |
| Forgot password | What the account's recovery profile asks for: a one-time code generated and sent **by the broker** to the recovery address stored in AD, security answers the broker checks against peppered hashes it keeps, and/or a code from the account's authenticator app, whose secret only the broker can read | the broker (LocalSystem on the DC), limited by policy: only accounts in the configured OUs, never built-in accounts, and protected accounts only through a recovery profile that names them |
| New user registration | Optional email verification and optional admin approval (both configurable) | the broker (LocalSystem on the DC), limited by policy: plain users in the registration OU only |
| Admin console (ADUC features) | Session ticket of a member of the admin group in the broker policy; password resets and changes to protected accounts need a recent sign-in (a password, or an Entra sign-in whose `auth_time` is recent) | the admin, via S4U impersonation, so AD's own permissions decide exactly what each admin can do |
| Helpdesk | Session ticket of a member of a helpdesk group, a recent sign-in for resets, and a check of the caller first (a code the broker emails to the user's recovery address, their authenticator app, or their security answers) | the helpdesk user, via S4U impersonation, so AD's delegation decides (for answers and authenticators in SHIP's own files, the helpdesk user must be able to write pwdLastSet on the user); the policy narrows it to chosen OUs and actions and never reaches protected accounts. A set-password link the helpdesk sends is used as the helpdesk user who sent it, after every check runs again |
| People search | Session ticket | the user, via S4U impersonation, so people only see what AD lets them read; the policy narrows which people and attributes are shown |
| My family (parents) | Session ticket of someone a kid names as a parent (`manager`, or the attribute the policy picks), for kids inside the policy's kids' OUs that aren't protected, admins or on the helpdesk; a recent sign-in to set a password | the parent, via S4U impersonation, so AD's delegation decides (Delegate control's Family preset). Extensions are taken back later as the parent who granted them, after every check runs again |
| Bedtime (family accounts, off by default) | None: a schedule, with nobody signed in | the broker (LocalSystem on the DC), limited by policy: only the disabled flag, only on kids' accounts inside the kids' OUs that pass every check, read again right before |

Because admin actions run as the admin's own identity, SHIP never needs Domain Admin rights of its own and never
re-implements AD permission checks. If someone can do it in ADUC, they can do it in SHIP, and nothing more.

The anonymous flows (forgotten password, registration) and the broker-written profile attributes run with the DC's own
rights, so AD itself doesn't limit them: the broker's policy checks do. Protected accounts (`adminCount=1`, for example
Domain Admins) are kept out of the anonymous flows by policy, unless the broker policy has a recovery profile that names
them and allows it (for example "a code by email and security answers, both required"). Because the broker on the DC does
this work, no domain admin credential has to live in the portal. Admins resetting other admins happens through the admin
console as the signed-in admin, and can be turned off.

## Direct LDAP mode: the exception

Some people can't install a service on a domain controller, or run Samba AD or OpenLDAP. For them the portal can run the
broker's logic itself and talk to the directory over LDAPS or StartTLS with a service account whose password comes from a
file (a Docker secret). Setup offers it as the second choice, with the trade-off spelled out: **the container then holds a
directory credential**, everything runs with that account's rights instead of each user's (there's no S4U over LDAP), and
the policy's allow-lists are the only thing narrowing them (for example the admin console may only change accounts in
the OUs the policy names). The decisions, proofs and refusals are the same code as on a DC. [ldap.md](ldap.md) has the
details and the least-privilege rights to delegate. The broker stays the default and the recommendation.

## Why the broker checks Entra tokens

"Sign in with Microsoft" uses the OpenID Connect authorization code flow. The browser side has to run on the portal (it's
the site Microsoft redirects back to, and it holds the credential that redeems codes), but the portal is the part SHIP
assumes can be taken over. So the portal never tells the broker who signed in. It passes on the raw ID token, and the broker
checks it as if it came from a stranger:

- The token is signed by Microsoft. The broker fetches the tenant's signing keys from `login.microsoftonline.com` itself,
  over HTTPS, so a portal can't hand it a key of its own choosing. The issuer, `tid` and audience must be the tenant and app
  in the broker's own policy, and the token must be current.
- The nonce is derived from the portal session the ticket will belong to. A portal (honest or not) can only turn a token
  into a session for the browser session that started that sign-in, and each token works once.
- The AD account comes from the token's `onprem_sid`, the objectSid Entra Connect synced, looked up by the broker. A user
  principal name is only used when the policy allows it, only together with `AllowedGroups`, and never to sign in to an administrative account.

What a stolen portal can do with this is what it can do with passwords: ask, and fail without real proof. What the portal
holds for Entra (a certificate that lets it redeem codes for SHIP's app registration) can't sign anyone in by itself,
because redeeming a code needs a person to sign in at Microsoft first, and gives no access to Microsoft Graph or to AD.

## The broker channel

There is no shared secret. Each side has its own key pair and pins the other side's public key.

1. **Enrollment.** The setup wizard creates a one-time enrollment code (valid 30 minutes, single use) and puts it in
   the installer command. The broker generates its own key pair in the Windows key store (non-exportable), connects to the
   portal, checks the portal's certificate fingerprint (included in the installer command), and proves it holds the code.
   The portal records the broker's certificate fingerprint. The code is then dead.
2. **Normal operation.** The broker opens the connection *outbound* (WebSocket over mutual TLS) to a LAN-only port on the
   portal and keeps it open. The DC needs no new inbound firewall rule. Both sides check the pinned fingerprints.
3. **Requests.** Every request has an id, an issued-at time and an expiry; the broker rejects replays and stale requests.
   Requests carry the user's proof, which the broker verifies itself. Session tickets are signed by the broker's key (kept in
   `ticket-key.bin` on the DC, DPAPI and SYSTEM and Administrators only, so restarts don't sign anyone out), bound to the
   user's SID and to the portal session, and short-lived.

What the portal's own channel key is worth to a thief: the ability to impersonate the portal *to the broker*, which only
lets them ask, and asking still needs proof. Broker software updates are never pushed by the portal.

## Installing the broker

Today the setup page shows a one-line PowerShell command to paste into an elevated window on the DC
([broker.md](broker.md#2-install-and-pair-the-broker)). Each portal image is built by the release workflow together with
a broker release, and knows the SHA-256 of that release's `install-broker.ps1` and `ship-broker.exe`. The command
downloads both from the GitHub release, refuses either one if its hash differs, installs and starts the service, and
enrolls it with the one-time code. Builds outside a release show the manual steps instead.

The setup page can also do this over **WinRM** ("Install it for me", [broker.md](broker.md#let-ship-install-it-for-you-winrm)).
The admin enters the DC's name and a domain admin account once; the portal keeps the password in memory for that install
only, signs in to the DC and runs the same pinned command, streaming its output to the page:

- HTTPS (port 5986) first. A certificate the container doesn't trust is used only after the admin confirmed its thumbprint,
  and the connection is pinned to it. HTTP (port 5985) only when HTTPS doesn't answer and the admin allowed it up front, and
  then every message is encrypted with the NTLM session key.
- The sign-in is NTLMv2 from .NET's own implementation (the container has no Kerberos libraries), naming the DC and, over
  HTTPS, bound to the TLS channel. The WS-Management client (`Ship.Portal/RemoteInstall`) is small: create a shell, run one
  command, read its output, delete the shell.

This is a one-time convenience, not a standing credential: the portal stores nothing from it, so a portal compromised later
gets nothing from it. It does widen what a portal that is already compromised *during* setup could take: the domain admin
password, while the install runs. Admins who don't want to accept that paste the command instead, and
`Ship__RemoteInstall__Enabled=false` removes the option.

The setup page finds domain controllers itself (DNS SRV records `_ldap._tcp.dc._msdcs.<domain>`, and a scan of the
browser's /24 only when that's a private network SHIP vouches for), and skips the setup code for browsers on the home
network ([broker.md](broker.md#who-needs-the-setup-code)). Still to come, as future hardening:
creating a `SHIP-SelfService` gMSA with delegations on only the OUs you picked in the same step (and the KDS root key if the
domain has none, with confirmation), so the anonymous flows no longer need the DC's own rights.

## Data and configuration

- Portal configuration is plain, non-secret JSON in `/config` (forms, branding, enabled features, OUs). It can live in git.
- The portal's private files in `/config/keys` are created with mode `0600`: the channel key, the ASP.NET data
  protection keys for cookies, and the certificate that lets the portal redeem Entra sign-in codes. None of them can change
  AD.
- The list of signed-in sessions (`sessions.json` in the data folder) holds who is signed in where, by a hash of each
  session id, never the id or the broker's ticket; losing it signs everyone out ([broker.md](broker.md#secureaccount-wasnt-me-links-and-signed-in-sessions)).
- No automatic configuration backups are written. Export is an explicit admin action, and exports never contain keys.
- Broker policy (allowed OUs, attribute allow-lists, rate limits, SMTP for one-time codes) lives on the DC, in
  `C:\ProgramData\SHIP Broker\policy.json`. [broker.md](broker.md#5-policy-policyjson) documents every setting.
- Portal settings that only change how the site looks (name, tagline, logo, accent color, the optional home portal link) live in `/config` too
  (`branding.json` and a `branding` folder).
- Each admin's pins (C35) are in `/config/pins`, one small file per admin named by a hash of their SID: at most 30 pins,
  each a kind, a GUID or query id and the name it had. A pin only leads to a console page, which checks the admin's rights
  as always; a file that's too big or can't be read counts as no pins.
- The service worker (`/sw.js`) only caches SHIP's static files (styles, scripts, fonts, icons) in the browser, never
  pages, API answers, the Blazor connection or anything about who is signed in.

## Settings

Admins change both kinds of settings in the portal's Settings area, but they flow differently:

`
 Settings page ── settings.get / settings.update / settings.reset ──> broker: admin check, recent sign-in, validation
      │                                                                  │  writes policy.json (atomic, folder ACL kept)
      │                                                                  ▼  audit event (8000s), applies at once (IOptionsMonitor)
      │                                                               features read the new values on their next request
      └── General: branding.json in /config, after the broker confirms the admin (admin.capabilities)
`

**Why the broker owns policy.** Policy decides who may do what to the directory: which OUs recovery reaches, which group
runs the console, what the broker may write with its own rights. If the portal kept it, code execution in the portal could
widen those rules and then use them, which is exactly what the design keeps out of the portal's reach. So the portal only
*asks* the broker to change policy, with the admin's session ticket as proof; the broker checks membership of the admin
group itself (the same `AdminGate` as the console), requires a recent sign-in, validates the values and records who
changed what. A compromised portal can't change policy without an admin's live, recent session, and every change is in the
DC's event log. Hand edits on the DC still work and are picked up automatically; an edit that can't be used keeps the last
good settings.

**How the screens are built.** Each feature's policy class is marked `[SettingsSection]` and its properties described with
`[Display]`, DataAnnotations and `[SettingEditor]`. The broker turns those classes into a schema by reflection
(`SettingsSchema`), so `settings.get` returns the sections, their fields (type, editor, rules, default, current value) and
any actions, and the portal renders them generically. Nested groups and lists of groups work the same way. Secrets never
go in policy.json: a write-only setting is stored by the host (the SMTP password in its DPAPI file) and the portal only ever
learns whether one is set. Each saved section carries a version, so a change made from an older copy is refused instead of
overwriting someone else's.

**Portal settings.** Look and feel can't affect what anyone may do, so it stays in the portal's config folder. The portal
still asks the broker (`admin.capabilities`, uncached) before saving, so only a current admin with a recent sign-in can
change it.

## How the broker code is organized

Each broker feature (sign-in and passwords, self-registration, forgotten passwords, profile editing, the admin console) is
built the same way, so a new one can copy any of them:

- **Contracts** in `Ship.Channel/Contracts/<Feature>.cs`: operation names, error codes, requests and responses. (Sign-in and
  passwords came first and use `BrokerOperations` and `BrokerErrorCodes` in `ChannelProtocol.cs`, with records in
  `CoreContracts.cs`.)
- **Decisions** in a `Ship.Broker.Core/<Feature>/` folder: one class per operation, the feature's policy section, and a
  small directory interface listing the only AD calls it needs. This is where proof is checked and allow-lists are applied,
  and it's what the tests exercise.
- **Directory calls** in `Ship.Broker/ActiveDirectory.<Feature>.cs`, which implements that interface and states for each
  call whether it runs as the user (`AsUser`, S4U) or as the broker (`AsBroker`).
- **Policy** in its own section of `policy.json`, bound the same way for every feature, and an event ID range of its own.

[development.md](development.md) has the details and the checklist for adding a feature.
