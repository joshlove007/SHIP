# SHIP as a sign-in provider for your apps (OpenID Connect)

SHIP can become the sign-in hub for the household's other apps: HomePort, Grafana, Portainer, Proxmox and anything else
that speaks OpenID Connect. People sign in with their directory account at SHIP, with SHIP's second factor, and the app
gets a signed token saying who they are. The app never sees a password.

## Status

**Sign-in works; userinfo, sign-out and the profile claims come next.** It's being built in small steps:

| Step | What | State |
|---|---|---|
| S4 | The signing key on the broker, its rotation | **This release** |
| | Discovery (`/.well-known/openid-configuration`) and the key set (`/oidc/jwks`) on the portal, the Settings panel with the key and its rotation buttons | **This release** |
| S5 | The app registry: who may use which app, client secrets | **This release** |
| | The ID token signing operation on the broker (no endpoint uses it yet) | **This release** |
| S6 | Sign-in itself: `/oidc/authorize` and `/oidc/token` (code flow with PKCE) | **This release** |
| S6, S7 | Userinfo, sign-out, and the profile, email and group claims | Later |

Apps follow the suite's [sign-in profile](suite/sign-in-profile.md).

## Broker mode only

The provider needs the [SHIP broker](broker.md) on a domain controller. In [direct LDAP mode](ldap.md) it's refused, and
Settings, Apps says why: the container would hold both the directory's service account and the key that signs for every
app, so anyone who took it over could sign in to every app as anyone. Keeping the key on the DC means a compromised
portal can't make a token by itself.

## Turning it on

Set **Issuer** in Settings, Apps (sign in with SHIP), or `OidcClients:Issuer` in `policy.json`, to SHIP's public address,
written exactly as the portal's `Ship__Hosting__PublicUrl`, for example `https://ship.example.com`: lowercase, no default
port, nothing after the host name. Apps compare the issuer exactly, character for character. Until it's set, the
provider is off and no key is made.

## Registering an app

Apps are registered by a SHIP admin in Settings, Apps (sign in with SHIP), never by the app itself. Each has a client ID,
a name, its exact redirect URIs (https, or http to `localhost` while setting up; no wildcards), who may use it
(`AllowedGroups`: groups, or `everyone`; never empty), the scopes it may ask for, the groups it may see when it asks for
`groups` (`GroupClaimFilter`, required then), whether it needs a second factor, and whether it's the home portal (at most
one app). [broker.md](broker.md#oidcclients-sign-in-with-ship-for-other-apps) lists every setting.

**Client secrets.** Save the app, then select **New secret for** it under the list. The broker makes a 256-bit secret and
saves only its SHA-256 hash; SHIP shows the secret once, in a dialog, and never again. Copy it into the app then. Making a
new one replaces the old at once. Settings refuses a hash SHIP didn't just make, so nobody can choose a secret.

## Discovery and keys

Once the issuer is set, apps find SHIP at `<issuer>/.well-known/openid-configuration` and its keys at `<issuer>/oidc/jwks`
([integration-contract.md](integration-contract.md#sign-in-provider-discovery-and-keys-contract-version-3)). Both are
public, anonymous and readable from any site (CORS `*`), never framed, and cached briefly (5 minutes and 1 minute). The
portal asks the broker for the keys at most once a minute; when the broker can't be reached it serves the last key set for
up to an hour, then `503`, never an empty set. Both answer `404` while the provider is off, including when the broker's
issuer and `Ship__Hosting__PublicUrl` differ by even a slash (Settings, Apps says so). The sign-in endpoints discovery
names for userinfo and sign-out (`/oidc/userinfo`, `/oidc/logout`) answer `501` until they arrive, and back-channel
logout is listed as not supported yet.

## Signing in to an app

The authorization code flow with PKCE (S256 only), as the suite's sign-in profile describes:

- **`/oidc/authorize`** (GET or a form POST) takes `response_type=code`, `client_id`, `redirect_uri`, `scope` (with
  `openid`), `state`, `nonce` and `code_challenge` with `code_challenge_method=S256`, and optionally `prompt`, `max_age`,
  `acr_values` and `id_token_hint`. The broker checks the app, that the redirect URI is exactly one it registered, the
  scopes and the hint before anything else; until then nothing is ever sent to the redirect URI (a plain error page
  instead). People who aren't signed in to SHIP sign in first and come back; `prompt=login`, `max_age=0`, a `max_age`
  that's run out or an app that needs a second factor send them to sign in again, once per request.
- **Signing in again** must really happen. SHIP puts a data-protected demand for that one request in the return address
  (`ship_reauth`), and only a sign-in finished with it marks its new session. An older session (even from the same
  second), a made-up or edited parameter, or one borrowed from another request or browser gets `login_required`, never a
  code. The new sign-in serves that request once, so reloading that address after the code was issued is `login_required`
  too. A demand from before the portal last started proves nothing either.
- **`max_age` still holds on the way back.** The new authentication may be no older than `max_age`, or 30 seconds if
  that's longer (`max_age=0`), when the person returns, however long the second step took before it finished. Coming back
  later (a tab left open, Microsoft's "Stay signed in?" left waiting) is `login_required`: start again from the app.
  `prompt=login` without `max_age` has 15 minutes.
- **Sign in with Microsoft** needs Entra's optional [`auth_time` claim](entra.md) for this: without it SHIP can't tell
  when the person entered their credentials, so `prompt=login`, `max_age=0` (and any `max_age`) can't succeed for
  Microsoft sign-ins. While an app's demand is pending, the sign-in page has Microsoft ask again, also after a failed or
  cancelled attempt.
- **`auth_time`** is when the whole sign-in finished: with a password and then an authenticator code (or setting one up),
  when the code checked out. With Microsoft it's Entra's `auth_time`, moved to the code only when Microsoft had
  authenticated within the 2 minutes before SHIP asked for the code, so an older single sign-on never looks new. It never
  changes after that. SHIP's own recent sign-in rules still count from the password or Microsoft step.
- **`prompt=consent` and `prompt=select_account`** are refused with `consent_required` and `account_selection_required`:
  SHIP has no consent screen or account chooser yet.
- **`prompt=none`** (renewal) follows the profile's rules in order: no or a bad `id_token_hint` is `invalid_request`, no
  SHIP session is `login_required`, someone else signed in to SHIP is `login_required`, a status that can't be read is
  `temporarily_unavailable` (never a "no"), a person who may no longer use the app (deleted, disabled, expired, locked out,
  not in its groups) is `access_denied`, a sign-in older than `max_age` (any sign-in, for `max_age=0`) is
  `login_required`, and `acr_values=mfa` without
  a second factor is `interaction_required`. Use top-level navigation for renewal, not a hidden iframe: `/oidc` is never
  framed, and its return page would be refused in an iframe. The suite profile does not require iframe-based renewal.
- The broker signs the ID token while the person is at SHIP; the portal keeps it behind a code that works once, within
  60 seconds, and sends the browser back with `code`, `state` and `iss` (RFC 9207). It goes back through a small SHIP
  page that refreshes to the app's exact redirect URI rather than a redirect: browsers hold a redirect chain that started
  with the sign-in form to SHIP's CSP `form-action 'self'`, which stays as it is. Errors go back the same way.
- **`/oidc/token`** takes `grant_type=authorization_code`, the code, the same redirect URI and the PKCE `code_verifier`,
  with the client secret as HTTP Basic or `client_id` and `client_secret` in the form. The broker compares the secret's
  hash in constant time; only a request with a live code reaches it. A wrong redirect URI or verifier uses the code up.
  The answer has the ID token and an opaque access token for five minutes (for userinfo, which comes next). Codes and
  access tokens live in the portal's memory only, so a restart means signing in again; SHIP runs as one instance.
- Both, like discovery, answer `404` while the provider is off, including when the broker's issuer isn't exactly
  `Ship__Hosting__PublicUrl`, so the `iss` in the answer is always the ID token's. A form over 32 KiB is refused, whether
  or not it says its length.

## The signing key

- **Where:** an RSA-3072 key (RS256) in the DC's machine key store, created by the broker and non-exportable, like the
  key the broker's channel certificate uses. The service can sign with it; nobody can copy it off the DC, and the portal
  never sees it.
- **Which key is which:** `oidc-keys.json` in `C:\ProgramData\SHIP Broker` lists the current key, an announced next key
  and replaced keys still published. It holds names and thumbprints only.
- **Key IDs:** each key's `kid` is its [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) JWK thumbprint (SHA-256,
  base64url). Apps that pin keys pin these thumbprints, as a list.
- **The key set is a list from the start:** the current key, plus any announced and retiring ones, each with its own
  `kid`. A later version with several brokers (C40) adds each broker's key to the same list.
- **No backup, on purpose.** A rebuilt DC makes a new key and apps pin it again, just as a reinstalled broker has to be
  paired again. Apps keep their own break-glass sign-in for that (sign-in profile §5).

## What the broker signs

The portal never gets the key, and it can't make the broker sign whatever it likes either. The broker's only signing
operation builds the whole token itself: a fixed header (RS256, `JWT`, the current key's `kid`), the issuer from its own
settings, `sub` from its own session ticket (the account's objectGUID), `aud` from the app registry, and `amr`, `acr` and
`auth_time` from how the person signed in. The portal names the app and passes on the app's `nonce`, `max_age` and
`acr_values`, and a request with anything more (claims, a header, an issuer) is refused. The account must be allowed to
use the app, and an app that requires a second factor gets one or nothing. Profile, email and group claims come with
sign-in itself.

## Rotating the key

Two steps, each by an admin with a recent sign-in, under **Signing key** in Settings, Apps:

1. **Prepare next key** makes a new key and publishes it next to the current one straight away. Settings shows its
   thumbprint: add it to every app that pins keys.
2. **Switch now** is allowed once the new key has been published for `KeyAnnouncePeriod` (7 days by default). From then on
   the new key signs, and the old one stays published for `RetiredKeyPeriod` (24 hours by default, far longer than any
   token SHIP signs lives), then is deleted.

Events 8400 to 8407 record every step ([broker.md](broker.md#7-event-ids)).
