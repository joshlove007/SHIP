# How SHIP works

SHIP has two parts, and the split between them is the whole point.

```mermaid
flowchart LR
    U[Browser] -- HTTPS --> R[Reverse proxy]
    R --> P["SHIP portal (Docker)<br/>no directory credentials"]
    B["SHIP broker<br/>Windows service on a DC"] -- "outbound mutual TLS,<br/>both keys pinned" --> P
    B -- "acts as the signed-in user (S4U)<br/>after checking their proof" --> AD[(Active Directory)]
```

| Part | Runs on | Does |
|---|---|---|
| **Portal** | Docker (Linux, non-root, read-only root filesystem) | The website: sign-in, self-service, the admin console, the helpdesk, Settings and the setup wizard |
| **Broker** | A Windows service on a domain controller | Checks proof from the person asking, then does the directory work. Sends one-time codes. Writes every action to the DC's event log |

## The portal holds nothing that can change your directory

Password portals usually keep a privileged account's password in their configuration, often encrypted with a key stored
right next to it. Anything a process can use without a person present, someone with root on that machine can use too, so
SHIP removes the credential instead of hiding it. What's in the container's `/config` can't change Active Directory: its
own keys (for cookies, the channel to the broker, and redeeming Microsoft sign-ins) and non-secret settings.

## The broker checks proof itself

The broker never takes the portal's word for who someone is. Every request carries proof the portal can't make up:

| Proof | How the broker checks it |
|---|---|
| A password | It asks Windows on the DC |
| A Microsoft Entra sign-in | It checks the ID token's signature against Microsoft's keys (fetched by the broker itself), the tenant, the app, the lifetime and the nonce, and maps the person by their on-premises SID |
| A one-time code | It generated the code, sent it to the recovery address stored in AD, and checks it |
| Security answers, an authenticator code | It keeps the answer hashes and authenticator secrets and checks them itself. The portal never reads stored ones; it only shows a new authenticator's key once, while the person sets it up |
| A session ticket | It signed the ticket itself, bound to the user and the browser session |

## And then acts as that person

Once the proof checks out, the broker does the work **as the signed-in person**, through a Windows feature called S4U
(Service for User). Active Directory then applies that person's own permissions: an admin can do in SHIP exactly what
they could do in ADUC, a helpdesk user what was delegated to them, and a parent what the Family preset gave them. SHIP
never needs Domain Admin rights of its own.

A few things nobody is signed in for (a forgotten password, a new account, bedtime for kids' accounts) run with the
broker's own rights, and the broker policy narrows them: which OUs, which attributes, never built-in or protected
accounts unless a recovery profile names them.

## Fail closed

If something is missing, unreadable or ambiguous (a group that can't be found, a setting that breaks its rules, an
attribute the broker can't read), SHIP refuses instead of guessing. Anonymous pages answer the same way, after the same
time, whether an account exists or not, so they can't be used to find usernames.

## The channel between them

There's no shared secret. Each side has its own key and pins the other's:

1. The setup page makes a one-time pairing token (30 minutes, single use) that holds the portal's certificate
   fingerprint and its channel address.
2. The broker makes its key pair in the DC's machine key store (not exportable), connects **out** to the portal, checks
   the portal's certificate and presents the token. The portal pins the broker's certificate.
3. From then on the broker keeps that connection open. The DC needs no inbound firewall rule, and the channel port serves
   nothing but the broker.

## Direct LDAP mode

For Samba AD, OpenLDAP, or a domain you can't install a service on, the portal can run the broker's logic itself and
connect over LDAPS or StartTLS with a service account. The trade-off: the container then holds that account's password,
and everything runs with its rights instead of each person's. Single sign-on for other apps (OpenID Connect) isn't
offered in this mode: it needs a broker. [ldap.md](https://github.com/joshlove007/SHIP/blob/main/docs/ldap.md) explains the rights to delegate.

## Where things live

| What | Where |
|---|---|
| Portal settings and branding | `/config` in the container (plain JSON, no secrets) |
| Portal keys | `/config/keys`, readable only by the container's user |
| Broker policy (who may do what) | `C:\ProgramData\SHIP Broker\policy.json` on the DC, changed through Settings |
| SMTP password, push tokens | Encrypted with DPAPI on the DC, write-only in Settings |
| Broker key | The DC's machine key store, not exportable |

Read [architecture.md](https://github.com/joshlove007/SHIP/blob/main/docs/architecture.md) for the full design, including what an attacker who takes over the portal can
and can't do.
