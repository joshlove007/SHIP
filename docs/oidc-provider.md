# SHIP as a sign-in provider for your apps (OpenID Connect)

SHIP can become the sign-in hub for the household's other apps: HomePort, Grafana, Immich, Nextcloud, Proxmox and
anything else that speaks OpenID Connect with PKCE. People sign in with their directory account at SHIP, with SHIP's second factor, and the app
gets a signed token saying who they are. The app never sees a password.

## Status

**Signing in, userinfo, sign-out and back-channel logout work.** It was built in small steps:

| Step | What | State |
|---|---|---|
| S4 | The signing key on the broker, its rotation | **This release** |
| | Discovery (`/.well-known/openid-configuration`) and the key set (`/oidc/jwks`) on the portal, the Settings panel with the key and its rotation buttons | **This release** |
| S5 | The app registry: who may use which app, client secrets | **This release** |
| | The ID token signing operation on the broker | **This release** |
| S6 | Sign-in itself: `/oidc/authorize` and `/oidc/token` (code flow with PKCE) | **This release** |
| S6, S7 | Userinfo, the profile picture, sign-out, and the profile, email and group claims | **This release** |
| S8 | Back-channel logout, and HomePort's sign-out addresses without registering them | **This release** |
| C30 | [Keeping SHIP sign-ins alive](session-activity.md) while people use an app, and linking a browser's sign-ins | **This release** |

Apps follow the suite's [sign-in profile](https://github.com/joshlove007/OwnWaters/blob/main/docs/suite/sign-in-profile.md). An app that also keeps its own people and groups may
read them through the [directory feed](directory-feed.md), with its sign-in registration as the credential and the
same group filter as the `groups` claim.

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

**Common apps.** **Add a common app** does it for Grafana, Immich, Nextcloud and Proxmox VE: enter the app's address and
who may use it, and SHIP fills in the redirect URIs and scopes, makes the secret, and shows exactly what to type into the
app. Set the issuer first.

**PKCE is required** (S256). An app that doesn't send it, such as Portainer, can't sign in with SHIP.

**Client secrets.** Save the app, then select **New secret for** it under the list. The broker makes a 256-bit secret and
saves only its SHA-256 hash; SHIP shows the secret once, in a dialog, and never again. Copy it into the app then. Making a
new one replaces the old at once. Settings refuses a hash SHIP didn't just make, so nobody can choose a secret.

## Discovery and keys

Once the issuer is set, apps find SHIP at `<issuer>/.well-known/openid-configuration` and its keys at `<issuer>/oidc/jwks`
([integration-contract.md](integration-contract.md#sign-in-provider-discovery-and-keys-contract-version-3)). Both are
public, anonymous and readable from any site (CORS `*`), never framed, and cached briefly (5 minutes and 1 minute). The
portal asks the broker for the keys at most once a minute; when the broker can't be reached it serves the last key set for
up to an hour, then `503`, never an empty set. Both answer `404` while the provider is off, including when the broker's
issuer and `Ship__Hosting__PublicUrl` differ by even a slash (Settings, Apps says so).

## Signing in to an app

The authorization code flow with PKCE (S256 only), as the suite's sign-in profile describes:

- **`/oidc/authorize`** (GET or a form POST) takes `response_type=code`, `client_id`, `redirect_uri`, `scope` (with
  `openid`), `state`, `nonce` and `code_challenge` with `code_challenge_method=S256`, and optionally `prompt`, `max_age`,
  `acr_values` and `id_token_hint`. The broker checks the app, that the redirect URI is exactly one it registered, the
  scopes and the hint before anything else; until then nothing is ever sent to the redirect URI (a plain error page
  instead). People who aren't signed in to SHIP sign in first and come back; `prompt=login`, `max_age=0`, a `max_age`
  that's run out or an app that needs a second factor send them to sign in again, once per request. With SHIP's
  [Sign people in automatically](entra.md#signing-in-automatically) on, the first sign-in may be made by Microsoft without
  a click; signing in again never is, and `prompt=none` still answers `login_required` without a SHIP session.
- **A form POST** from the app's site arrives without SHIP's session cookie (`SameSite=Lax`), so SHIP checks it, refuses
  what it would refuse, and otherwise goes on to the same request as a GET of its own, with every parameter, before it
  looks for a session. That GET must fit an 8,000-character address: a longer request is `invalid_request`.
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
  when the person entered their credentials, so no app sign-in can succeed with a Microsoft sign-in (every ID token
  carries `auth_time`, see below; SHIP warns admins when the claim is missing). While an app's demand is pending, the sign-in page has Microsoft ask again, also after a failed or
  cancelled attempt.
- **`auth_time`** is when the whole sign-in finished: with a password and then an authenticator code (or setting one up),
  when the code checked out. With Microsoft it's Entra's `auth_time`, moved to the code only when Microsoft had
  authenticated within the 2 minutes before SHIP asked for the code, so an older single sign-on never looks new. It never
  changes after that. SHIP's own recent sign-in rules still count from the password or Microsoft step. **Every ID token
  carries it** (suite sign-in profile 1.2, §2.8): a session that doesn't know when the person signed in (a Microsoft sign-in
  without the optional `auth_time` claim) gets `login_required` rather than a token with an invented time.
- **`amr` and `acr`**: `mfa` is in `amr` (and `acr` is `mfa`) whenever a second factor SHIP relies on happened: a code from
  an authenticator app gives `pwd`, `otp`, `mfa`; a passkey used instead of that code gives `pwd`, `swk`, `mfa` (suite sign-in
  profile 1.3; never `hwk`, since SHIP asks for no attestation, and never `user` or `pin`); a Microsoft sign-in whose own second factor shows in Entra's `amr` gives
  `pwd`, `mfa`, but only with `TrustEntraMfa` on (the default). With it off and no SHIP code asked for, the token says `pwd`.
  Never `mfa` when none was proved.
- **`prompt=login` and `max_age=0`** need a genuinely new sign-in: the first step and the finished sign-in are both after the
  request was made. A Microsoft sign-in from just before the app asked doesn't count as new, even when a code entered after it
  moves `auth_time`.
- **`groups`** stays filtered per app (the client's `GroupClaimFilter`).
- **`prompt=consent` and `prompt=select_account`** show a SHIP page before the app gets anything: who's signed in, **Continue**,
  **Use a different account** (a new sign-in) and **Cancel** (the app gets `access_denied`). With `consent` it also lists
  what the granted scopes tell the app. The page is asked for by the app each time; SHIP doesn't remember an approval, and
  without the prompt nothing changes. Signing in again for the request, as with `prompt=login`, already picks the account, so
  `select_account` doesn't ask a second time.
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
  The answer has the ID token and an opaque access token for five minutes.
  With `grant_type=client_credentials` and `scope=ship.directory.read` it gives an app that an admin allowed the [directory feed](directory-feed.md) a
  feed-only access token instead (no ID token, no refresh token); userinfo refuses it. With `scope=ship.session.activity`
  it gives an app allowed to [keep SHIP sign-ins alive](session-activity.md) a token for that call only. Codes and
  access tokens live in the portal's memory only, so a restart means signing in again; SHIP runs as one instance.
- Both, like discovery, userinfo, the picture and sign-out, answer `404` while the provider is off, including when the
  broker's issuer isn't exactly `Ship__Hosting__PublicUrl`, so the `iss` in the answer is always the ID token's (and `503`
  while SHIP can't tell). A form over 32 KiB is refused, whether or not it says its length.

## What the app is told

The ID token and userinfo carry the same claims, chosen by the granted scopes:

| Scope | Claims |
|---|---|
| `openid` | `sub`, the account's objectGUID |
| `profile` | `name`, `given_name`, `family_name`, `preferred_username` (sAMAccountName), `upn`, `ship_roles` (`admin`, `helpdesk`), `ship_pwd_expires_at` (a date, or `never`), `ship_recovery_ready`, `ship_mfa_enrolled`; `picture` in userinfo only |
| `email` | `email`, `email_verified` |
| `groups` | `groups`: those of the app's `GroupClaimFilter` the person is in, nested membership included |

- A claim without a value is left out. `ship_recovery_ready` and `ship_mfa_enrolled` are also left out when SHIP can't
  tell, for example because an authenticator or the security answers can't be read.
- If the profile, a role or a group can't be read, the answer is `temporarily_unavailable`, never a token or userinfo
  with those claims incomplete. That includes a group in `GroupClaimFilter`, or an admin or helpdesk group, that isn't
  found or whose name two groups share, when SHIP can't confirm the person is in it: fix the name.
- `email_verified` is `false` unless `OidcClients:EmailVerified` is on. Turn that on only if you check directory mail
  addresses yourself: nobody verifies AD's `mail`.
- An app gets the ID token back as `id_token_hint`, often in a URL, so SHIP keeps the whole token within 6,144
  characters. A longer one first gets an empty `groups` list with `_ship_groups_truncated: true`; if it's still too long,
  the profile and email claims are left out of it too. Userinfo always has everything. Apps that map groups from the ID
  token then map no role, as the sign-in profile says; keep `GroupClaimFilter` to the groups the app needs.

**Userinfo.** `GET` or `POST /oidc/userinfo` with the access token as `Authorization: Bearer`. It checks again that the
account is enabled and in the app's groups, and reads the claims as they are then. A person who fails that gets
`invalid_token`; something that can't be
read gets `503`, never a refusal. The portal keeps an answer until the access token expires (five minutes), so a change
shows at the next sign-in.

**The portal can't choose who's read.** When the broker signs an ID token, and only after all of its checks, it also
gives the portal a random proof for that person, app and scopes. It lasts seven minutes (the code's one and the access
token's five), the broker holds only its hash, in memory, and userinfo reads nothing without it. The app never sees it.
One person has at most 20 at a time, so a flood of sign-ins pushes out only their own. After the broker restarts, access
tokens already given out answer `invalid_token` and the app signs in again.

**The picture.** `picture` is an address at `/oidc/picture` with its own unguessable value, so an app's page can show it
in an image tag, from another site too. It works while the access token does. The portal keeps one copy of each person's
photo, at most 64 MB of them in all; past that the oldest go, and their pictures until the next sign-in.

## Signing out

`/oidc/logout` (GET, or a form POST of at most 32 KiB) takes `id_token_hint`, `client_id`, `post_logout_redirect_uri` and
`state`. The broker checks that the hint is one SHIP signed for the app (an expired one is fine) and that the redirect URI
is exactly one the app registered, before anything happens.

- SHIP's session cookie doesn't come with another site's form post (`SameSite=Lax`), so a POST is only checked, and SHIP
  goes on to the same request as a GET of its own, which has the cookie.
- With a hint naming the person signed in to SHIP in this browser, SHIP ends that session and goes to the redirect URI,
  with `state`. With nobody signed in there, it goes to the redirect URI too.
- A hint naming someone other than the person signed in here ends nothing on its own: SHIP asks **Sign out of SHIP?** with
  the signed-in name, as below. With nobody signed in, it goes straight to the redirect URI (with `state`), hint or not.
- Without a hint (an older HomePort keeps no ID token to send) but with the app's `client_id`, SHIP asks **Sign out of
  SHIP?**. Only **Yes**, a form post from that page with its antiforgery token, ends the session; then a page that goes on
  by itself (not a redirect, which the page's CSP would block after a form post) takes the person to the redirect URI,
  already checked against the app's registered ones, with `state`. **No, go back** goes back to the app. A GET
  without a hint never ends a session, so another site can't sign people out.
- After any sign-out from a browser (of SHIP, or an app's sign-out through this page), the next sign-in to an app from
  that browser shows the **Continue** page first, as for `prompt=select_account`, and `prompt=none` gets
  `interaction_required` (never a Continue page), but only where it would otherwise have got a code: an outage
  (`temporarily_unavailable`) or a disabled account (`access_denied`) gets its own answer first, in the sign-in profile's
  §2.7 order. A cookie, `ship.oidc.out`, remembers it for 8 hours (as long as a SHIP session lasts); Continue
  or a new sign-in to SHIP clears it. It grants nothing; it only adds a click.

### Back-channel logout

SHIP supports OpenID Connect Back-Channel Logout 1.0 (`backchannel_logout_supported` and
`backchannel_logout_session_supported` are `true`). Every ID token carries `sid`, the same for every app one SHIP session
signs in to. When someone ends a SHIP session (Sign out, also inside a frame; signing out elsewhere; an admin's **Sign out
all sessions**; a password change or reset; a "Wasn't me" link), each app that session signed in to and that has a
back-channel address gets a POST with a form field `logout_token`:

- signed by the broker with the provider's key (the same `kid`s as `/oidc/jwks`), header `RS256`/`JWT`;
- `iss`, `aud` (the app's client ID), `iat`, `exp` (two minutes on), a fresh `jti`, `events` with
  `http://schemas.openid.net/event/backchannel-logout`, and `sid`; never a `nonce`.

It's sent from the portal's server in the background, so it never holds up the sign-out: five seconds a try, and a `429`,
a `5xx` or no answer is tried again after 2, 10 and 30 seconds with a new token. Any other answer is final (`200`, also
when the app had no such session; `400` for a token it refused; `404` while it has this off). Redirects aren't followed.
At most 8 apps are told at once. SHIP records the app on the session before the app gets its code, so a session that
ended meanwhile gives the app `login_required` and nothing else.

Sessions that only went idle or expired send nothing: the app keeps its own session as long as it likes. But when every
session of an account is ended at once (a password change or reset, an admin's **Sign out all sessions**, "Wasn't me"),
each app the account signed in to in the last 30 days also gets a token with only `sub`, which ends all of the person's
sessions there, even where SHIP's own session has long gone idle. The portal keeps that list in `oidc-apps.json` in its
data folder, and an app stays on it until it has answered, so one that couldn't be reached is tried again at the next
account-wide end. A password change that keeps the session it was made from doesn't send these. A token with only `sub`
that is tried again (up to about 42 seconds after the end) can also end a session the person signed in to the app again
within that time; that errs on the safe side.

**HomePort, with nothing to copy.** For the app ticked **Home portal** whose redirect URI is HomePort's SHIP callback
(`https://home.example.com[/base]/api/v2/oidc/ship/callback`), SHIP works out HomePort's back-channel address
(`.../api/v2/oidc/ship/backchannel-logout`) and its sign-out return page (`.../signed-out`) from that callback, so existing
setups get both as soon as SHIP is upgraded. An address an admin entered in **Back-channel logout URI** or
**Sign-out redirect URIs** always wins, and nothing is written to the settings.

One sign-out (Sign out, also inside a HomePort card; **Sign out** on one session in **Where you're signed in**; an app's
own sign-out) only ever sends `sid` tokens, for the session that ended. A token with only `sub` ends the person's sessions
on every device, so it's kept for ending a whole account, as above. When the session that ended never signed in to an app,
that app isn't told, even when the sign-out was in its frame: HomePort staying signed in beats signing every device out.

Events: 8429 on the broker for each token signed (the app, the address, one session or a person); on the portal 8430 and
8431 when `oidc-apps.json` can't be read or saved, 8442 sent,
8443 refused by the app, 8444 a try that failed and will be retried, 8445 given up, 8446 the broker didn't sign,
8447 too many waiting, 8448 an unexpected failure, and 8449 someone said Yes to **Sign out of SHIP?**.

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
use the app, and an app that requires a second factor gets one or nothing. Profile, email and group claims are read by the
broker too, for the scopes the app may have.

## Rotating the key

Two steps, each by an admin with a recent sign-in, under **Signing key** in Settings, Apps:

1. **Prepare next key** makes a new key and publishes it next to the current one straight away. Settings shows its
   thumbprint: add it to every app that pins keys.
2. **Switch now** is allowed once the new key has been published for `KeyAnnouncePeriod` (7 days by default). From then on
   the new key signs, and the old one stays published for `RetiredKeyPeriod` (24 hours by default, far longer than any
   token SHIP signs lives), then is deleted.

Events 8400 to 8407 record every step ([broker.md](broker.md#7-event-ids)).
