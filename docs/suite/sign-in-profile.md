# Suite sign-in profile

> **Moved.** This profile and its vectors now live in
> [OwnWaters](https://github.com/joshlove007/OwnWaters/blob/main/docs/suite/sign-in-profile.md), and changes are made there. This copy stays until
> HomePort has moved.

**Version 1.2, 2026-12-30.** Apache-2.0, like the Dock protocol.

This is the shared rulebook for how the apps in the suite sign people in: SHIP, HomePort, Rigging, and any app that
wants to join. Each app keeps its own sign-in code; this document and [`sign-in-vectors.json`](sign-in-vectors.json)
are what they share. Every app SHOULD run the vectors in its own tests, so the apps agree on what "valid" means without
sharing a library.

Keywords MUST, SHOULD and MAY are as in RFC 2119.

## 1. Which ways to sign in

| Way | When | Notes |
|---|---|---|
| **OpenID Connect** (SHIP, Entra ID, others) | The preferred way, everywhere | §2. SHIP is the preferred provider for directory accounts once its provider is live |
| **Local break-glass admin** | Every app has one | §5. For when the provider or directory is down |
| **LDAP password sign-in** | Standalone installs with no provider | §4. **Off by default.** Every app that takes directory passwords is one more place a compromise can collect them, and an LDAP bind can't prove a second factor |

An app that offers several ways MUST key accounts by provider and subject (§2.4), never by a name or email that two
ways could share.

## 2. OpenID Connect

### 2.1 Flow

- Authorization code flow with **PKCE S256** (RFC 7636). No implicit flow, no hybrid flow, no resource owner password
  grant, and never `plain` PKCE.
- A fresh, unguessable `state` and `nonce` for every sign-in, kept server-side or in an encrypted, short-lived cookie,
  and single use.
- Redirect URIs are registered exactly: https only (http only for loopback during development), with no wildcards.
- Confidential clients authenticate to the token endpoint. Prefer `private_key_jwt` where the provider supports it,
  because then no shared secret exists. Otherwise use a client secret from a file or a secret store, never from a
  command line or the image.
- Discovery (`/.well-known/openid-configuration`) and the JWKS are fetched over https. The app caches them, and on an
  unknown `kid` it refreshes at most once a minute.

### 2.2 Checking the ID token

After the signature checks out against the provider's JWKS, the app MUST check all of the following, in any order. The
`idToken` vectors cover each rule.

| Rule | Reject with |
|---|---|
| `alg` is the provider's signing algorithm (RS256 for SHIP and Entra). Never `none`, never an HMAC algorithm | `algorithm` |
| `iss` equals the configured issuer **exactly**: no trailing-slash or case tolerance | `issuer` |
| `aud` is the client id, or an array containing it, and every other value in it is an audience the app explicitly trusts (none by default; OIDC Core §3.1.3.7) | `audience` |
| If `aud` has more than one value, `azp` is present and equals the client id | `azp` |
| `exp` is after now, minus at most 60 s of clock skew | `expired` |
| `iat` is not after now plus 60 s | `issued-in-future` |
| `nbf`, if present, is not after now plus 60 s | `not-yet-valid` |
| `nonce` is present and equals the one sent | `nonce` |
| `sub` is present and not empty | `subject` |
| `auth_time`, if present, is not after now plus 60 s. When the app sent `max_age`: `auth_time` is present, and now − `auth_time` ≤ `max_age` + 60 s. When the app sent `prompt=login` (or `max_age=0`): `auth_time` is present and not before the moment the app started this request, minus 60 s | `auth-time` |
| For an admin sign-in (§2.3): proof of a second factor | `mfa-required` |

### 2.3 Admins need a second factor

A sign-in that grants an app's admin role MUST prove a second factor:
- `acr` equals `mfa` (SHIP's value), **or**
- `amr` contains `mfa` (RFC 8176, which Entra uses).

The app SHOULD ask for it rather than just check it: `acr_values=mfa` for SHIP, and a Conditional Access policy or
`claims` request for Entra. For Entra, `amr` only appears after it's enabled in the app registration's manifest.

A sign-in without that proof MAY still get a non-admin role. The app then offers "Sign in again with your second
factor" for admin pages, rather than failing the whole sign-in.

### 2.4 Accounts and claims

- An account is identified by **(`iss`, `sub`)**. For SHIP, `sub` is the account's `objectGUID` (§6), stable across
  renames and moves.
- `preferred_username`, `upn`, `email` and `name` are for display, and for matching **only** when the admin links an
  existing local account once, by hand.
- An email address is never used to link or create accounts unless `email_verified` is `true`. SHIP sends `false`
  unless its admin opted in, because nobody verifies AD's `mail`.

### 2.5 Groups and roles

The `groupMapping` vectors cover this.
- The app maps groups to its roles through a table its admin sets, **one table per source**: per provider issuer
  (group names from SHIP; group object ids from an Entra tenant), and one for LDAP sign-in. A value from one source is
  only ever looked up in that source's table, so a group someone can name in one source never matches an entry meant
  for another.
- Values compare with **ASCII-only case-insensitivity**: `A`-`Z` equal `a`-`z`, and every other character must match
  exactly. There's no trimming, no Unicode case folding and no normalization. That's the same in every language, and
  it never lets a look-alike character (a soft hyphen, a zero-width space, the Kelvin sign U+212A, the long s U+017F)
  match.
  Admins type non-ASCII group names into the table with the same case the directory uses. Never use a culture-aware
  comparer, a collation or Unicode case folding. Entra ids are GUIDs, so this is plain case-insensitive hex.
- With several matches, the **highest** role wins, by the app's own role order.
- **Fail closed:** no `groups` claim, an empty one, SHIP's `_ship_groups_truncated: true`, or Entra's group overage
  (`_claim_names.groups`, or `hasgroups: true`) all mean **no mapped role**.
  - The app says why ("Too many groups to read; ask your admin"), and never treats a missing or cut list as "no
    restrictions".
  - An app MAY resolve Entra's overage through Microsoft Graph, with its own permission.
- SHIP only sends groups in the client's `GroupClaimFilter`, so an app sees only the groups its admin allowed.

### 2.6 Sessions and sign-out

- The app's session lasts at most as long as its own policy. It re-checks with the provider at least every 8 hours,
  as §2.7 says.
- **RP-initiated logout:** the app's "Sign out" ends its own session, then sends the browser to the provider's
  `end_session_endpoint` with `id_token_hint` and a registered `post_logout_redirect_uri`.
- **Back-channel logout:** if the app registers a back-channel URI, it validates every logout token (the
  `logoutToken` vectors) and ends every session from **that issuer** that matches `sid`, or every session of that
  issuer's `sub` when there's no `sid`. `sid` and `sub` are only unique within an issuer, so sessions are looked up by
  (`iss`, `sid`) or (`iss`, `sub`), never by `sid` alone.

| Rule for a logout token | Reject with |
|---|---|
| Signature, `alg`, `iss` and `aud` as in §2.2 | `algorithm`, `issuer`, `audience` |
| `exp` is present and after now, minus at most 60 s (Back-Channel Logout §2.4 requires it) | `expired` |
| `iat` is not after now plus 60 s, and not older than 300 s | `issued-in-future`, `too-old` |
| `jti` is present and not seen before (keep seen values for at least 10 minutes) | `replay` |
| `events` is an object whose `http://schemas.openid.net/event/backchannel-logout` member is present and is itself a JSON object | `events` |
| `sub` or `sid` is present | `subject` |
| `nonce` is **absent** | `nonce` |

### 2.7 Renewal with `prompt=none`

The `renewal` vectors cover this. `access_denied` names no user, so an app can only treat it as a definite "no" if
it knows the error is about *its* person, and about a status the provider actually read. That's why the provider rules below exist.

**The app sends** an authorization request with `prompt=none`, plus:
- `id_token_hint`: the last ID token it got from that provider for this person;
- the same `acr_values` it requires;
- `max_age` if it wants a recent authentication. `max_age` bounds `auth_time`. Only a provider that follows rule 7
  below (SHIP), and only when the app also sends `acr_values=mfa`, ties it to when the second factor was proved; for others, MFA freshness needs that provider's
  own controls (for Entra, Conditional Access sign-in frequency).

**A provider in the suite (SHIP) MUST answer in this order:**

| # | Situation | Answer |
|---|---|---|
| 1 | `id_token_hint` is missing, or isn't an ID token this provider signed for this client (wrong signature or issuer, `aud` doesn't contain the requesting `client_id`). An expired hint is fine | `invalid_request` |
| 2 | No session at the provider | `login_required` |
| 3 | The session's person isn't the hint's `sub` (someone else signed in to the provider in this browser) | `login_required`. The provider MUST NOT evaluate the session's person against this client |
| 4 | The provider can't determine the hinted person's status or group membership: the directory can't be reached, or a read failed or came back cut short | `temporarily_unavailable` (or `server_error`). **Never** `access_denied`: only a status the provider actually read can refuse |
| 5 | The hinted person may no longer use this client, as read: disabled, expired, paused, not in the client's allowed groups, or deleted (a lookup by `objectGUID` that succeeded and found nothing) | `access_denied` |
| 6 | `max_age` was sent, and the person authenticated longer ago than that | `login_required` |
| 7 | `acr_values=mfa` was sent, and the session has no second factor (within `max_age` when sent) | `interaction_required` |
| 8 | Otherwise | A code. The new ID token's `sub` equals the hint's |

**The app MUST map the answer like this:**

| Answer | What the app does |
|---|---|
| A code, exchanged, with an ID token that passes §2.2, whose `sub` equals the hint's, and whose groups (§2.5) still map to the session's role | Renewed: extend the deadline |
| The same, but the groups now map to a lower role | Renewed with the lower role (reason `role-lowered`) |
| The same, but the groups now map to a higher role | Renewed with the session's current role. The higher role needs an interactive sign-in (with §2.3's second factor for admin) |
| The same, but the groups map to no role, or the list is missing, empty or cut short (§2.5) | Sign in again (reason `role-gone` or `groups-unread`). Never a definite no: the next interactive sign-in decides |
| A code whose exchange gets an OAuth error body other than the outage answers in the next row (`invalid_grant`, `invalid_client`, `unauthorized_client` or another `error`), or whose ID token fails §2.2 | Sign in again |
| A code whose exchange fails in transport, times out, gets a 5xx, a 408 or 429 (whatever the body says), a 4xx without an OAuth `error` body, or an `error` of `server_error` or `temporarily_unavailable` | An outage, never a "no". The app's bounded grace applies. This row takes precedence over the one above |
| A code whose ID token's `sub` differs from the hint's | Not renewed: end the session and ask for an interactive sign-in (reason `subject-changed`) |
| `access_denied`, from a provider that follows rules 3 and 4 (SHIP) | **A definite no:** end every session and token of that person, and stop their access |
| `access_denied` from any other provider | Sign in again: the error may be about someone else in this browser |
| `login_required`, `interaction_required`, `consent_required`, `account_selection_required` | Sign in again: end the session and ask for an interactive sign-in, but keep the account and its links |
| `invalid_request` | Sign in again, and log it: the app's own request is wrong (a missing or unusable hint) and retrying won't help |
| `server_error`, `temporarily_unavailable`, no answer | An outage, never a "no". The app's bounded grace applies |
| Any other error (`unauthorized_client`, `invalid_scope`, `unsupported_response_type`, the request-object errors, or anything unknown) | Sign in again, and log it. **Never** end access |

**Renewing an admin role is an admin sign-in** for §2.2 and §2.3. When the role the renewal keeps is admin (the
session's role, and the groups still map to it), the new token must prove a second factor. If it doesn't (for
example an Entra session that skipped MFA, since Entra ignores `acr_values`), the result is `sign-in-again`, never a
quiet renewal or a quiet downgrade to a lower role. A lower role that the groups themselves now map to
(`renewed-lower-role`) is not a downgrade for this purpose: that role doesn't need a second factor.

**Bounded grace.** During an outage the app MAY keep a person's access past its deadline once, for at most 60 minutes,
retrying meanwhile. When the grace runs out and the provider still can't answer, the person signs in again
interactively (`sign-in-again`), which fails until the provider is back. That's never `end-access`. Longer outages are
what the break-glass admin (§5) is for.

Entra doesn't promise rules 3 and 4, so for Entra, `access_denied` means "sign in again" unless an app adds its own account
check (Microsoft Graph, say).

### 2.8 What a provider in the suite sends (SHIP)

A provider that follows this profile (SHIP) MUST, in every ID token it signs:

- **Carry `auth_time`**: when the person last entered their credentials, and for a sign-in finished with a second step, when
  that step finished. A provider that doesn't know when (a Microsoft sign-in whose token had no `auth_time`) refuses
  with `login_required` rather than sending a token without it or inventing a time. Apps still accept a missing `auth_time`
  from other providers (§2.2) unless they sent `max_age` or `prompt=login`.
- **Show a second factor in `amr`** whenever one it relies on happened: `mfa` is in the list (and `acr` is `mfa`) after a
  code from an authenticator app (`pwd`, `otp`, `mfa`), and after Microsoft's own second factor (`pwd`, `mfa`) when the
  provider is set to trust it (SHIP's `TrustEntraMfa`, on by default). With that trust off, Microsoft's second factor adds
  nothing: the token says `pwd` unless the provider asked for a code of its own. Never `mfa` when none was proved.
- **Make `prompt=login` and `max_age=0` a genuinely new sign-in**: the person signs in again for this request, and both the
  first step (the password, or the sign-in at Microsoft) and the finished sign-in are after the request was made. An older
  session, an older single sign-on at Microsoft, or a sign-in that a second step merely finished is never new. Otherwise the
  answer is `login_required`.
- **Filter `groups` per client.** Only the groups the client's admin allowed (SHIP's `GroupClaimFilter`) appear, so an app
  never sees more than its own sign-in is meant to show it. §2.5 still applies when the list is cut short.

## 3. PKCE

`code_verifier`: 43 to 128 characters from `A-Z a-z 0-9 - . _ ~`, with at least 256 bits of randomness.
`code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))`, without padding. The `pkce` vector is RFC 7636's own
example.

## 4. LDAP password sign-in (standalone installs only)

- **Off by default**, and the admin's choice. The settings page says that the app will see directory passwords, and
  that LDAP can't prove a second factor, so admin roles from LDAP sign-in need the app's own second factor (TOTP).
- **LDAPS** (or StartTLS) only, never plain LDAP. Trust the directory's **CA certificate** (for AD, the AD CS root),
  pinned in the app's settings, rather than the server's leaf certificate, which renews. The server name is checked.
- **Bind as the user.** Validate the password by binding as that person, never by comparing hashes. A search account,
  if one is needed to find the user, is read-only and holds no other rights.
- **Never bind with an empty password.** RFC 4513 §5.1.2 treats a name with an empty password as an "unauthenticated"
  bind. It says servers SHOULD refuse those and clients SHOULD disallow empty passwords, but servers such as Active
  Directory accept the bind anyway, so it "succeeds" without checking anything. Refuse it before contacting the
  server, whatever the server does (`empty-password` in the `ldapBind` vectors).
- **Escape everything you build** (`ldapFilterEscape` and `ldapDnEscape` vectors):
  - values inside a search filter with RFC 4515 (`\` `*` `(` `)` and NUL, as `\5c` `\2a` `\28` `\29` `\00`);
  - values inside a DN with RFC 4514.
- **Failures look the same:** an unknown user, a wrong password, a disabled account and an expired password give the
  same "That didn't work" answer and take similar time. Per-account and per-address throttling apply as for any
  sign-in.
- Group membership comes from the directory (`memberOf`, or AD's `tokenGroups` for nested groups), mapped as in §2.5.

## 5. Local break-glass admin

- One local admin, created at setup, for when the provider or directory is down.
- It requires the app's own second factor (TOTP), and by default works only from the local network (the app's LAN
  ranges, judged from the trusted-proxy rules).
- Every use is audited and raises the app's security alert. The password is long, random and kept in the owner's
  password manager.
- It isn't a daily account. Apps SHOULD show a banner while it's signed in.

## 6. objectGUID as text

When an app writes an AD `objectGUID` as text (SHIP's `sub`, Dock's `subject.id`), it uses the 36-character lower-case
form, in the byte order Windows and .NET (`new Guid(byte[])`) use: the first three groups are little-endian. The
`objectGuid` vectors show it.

## 7. Using the vectors

[`sign-in-vectors.json`](sign-in-vectors.json) holds the cases. Every section lists its fixed inputs, then cases with
an expected result:
- `accept`;
- `reject` with the reason token from the tables above;
- `attempt` (an LDAP bind that goes ahead);
- for group mapping, the `role` (or `null`) and whether the list was `truncated`;
- or an exact output.

Each case fails at most one rule, so the reason is unambiguous.

**How a case combines with its section's `base`:**
- `header` and `claims` merge **one level deep**: each key the case lists replaces the base's value **whole** (arrays
  and objects aren't merged further), and a key set to `null` is **removed**.
- `admin: true` means the sign-in would grant an admin role (§2.3).
- `maxAge` is the `max_age` the app sent, or `null` for none.
- `prompt` is the `prompt` the app sent, or `null`; `requestedAt` is the Unix time the app started the request (§2.2), used with `prompt: "login"`.
- In `groupMapping`, `issuer` is the source (`context.defaultIssuer` when absent; `ldap` for LDAP sign-in), and the
  case is looked up in that source's table in `context.maps`.
- In `renewal`:
  - `provider` cases give the provider's `session` (`null` for none; `account` is `active`, a refusing state such as
    `disabled`, or one it couldn't read: `unreadable`, `groups-truncated`), the `hint` (`null` for none) and the
    `request`, and expect a code or an `error`.
  - `client` cases give the `answer`: an `error`, a `timeout` (with `graceExpired` once the §2.7 grace has run out), or a `code` with the new token's `sub`, whether it proves a
    `secondFactor`, and the `role`
    its groups map to (or `groupsTruncated`, `groupsMissing`, `idTokenRejected`, or `exchangeError`, which is an OAuth error such as
    `invalid_grant`, or `timeout`, `http-408`, `http-429`, `http-503`, `temporarily_unavailable`). The session's role is
    `context.sessionRole` unless a case gives its own `sessionRole`. `providerFollowsRules3And4` says whether the
    provider promises §2.7's rules 3 and 4.
  - Client `expect` values: `renewed` (extend the deadline), `renewed-lower-role`, `renewed-same-role` (keep the
    current role though the groups now allow more), `sign-in-again` (end this session and ask for an interactive
    sign-in, keeping the account and its links), `outage` (bounded grace, never a no) and `end-access` (the definite
    no: end every session and token of that person).
- Context fields: `trustedAudiences` are the extra audiences the app trusts (§2.2); `seenJti` are logout-token ids
  already used (§2.6).

Signatures aren't part of the vectors; each app tests its JWKS handling with its own keys. SHIP's tests check the LDAP,
DN and objectGUID vectors against SHIP's own code.

## Changes

- **1.2** (2026-12-30): §2.8, what a provider in the suite sends: `auth_time` always, `mfa` in `amr` whenever a second factor
  happened (Microsoft's included when the provider trusts it), `prompt=login` and `max_age=0` force a genuinely new sign-in, and `groups` is filtered per
  client. §2.2 gets the `prompt=login` rule for `auth_time`; three `idToken` vectors cover it.
- **1.1** (2026-12-22): §2.7, renewal with `prompt=none`: the provider's rules for `id_token_hint`, including
  `login_required` when someone else is signed in, and how the app maps each answer. `renewal` vectors.
- **1** (2026-12-22): first version.
