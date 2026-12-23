# Integration contract

Contract version 3 (version 2 plus OpenID Connect discovery and keys; nothing was removed or renamed)

What other apps (a home portal, a dashboard, an uptime monitor, a Prometheus server) may rely on when they work with SHIP.
SHIP works fully on its own: nothing here needs another app, and SHIP never calls one. Anything not listed here (other
pages, the broker channel, `/api` and internal endpoints, HTML, CSS classes, event IDs) can change in any release.

## Rules

- **Changes are additive.** A new release may add paths, metrics and label values; it doesn't remove or rename the ones
  below. The label names of a metric below don't change either: adding one would change every series in the family,
  so a metric that needs different labels is published under a new name, next to the old one.
- **Renames keep the old name for one release.** When something here has to be renamed, the old name keeps working (or
  keeps being published next to the new one) for one more release, and the release notes say so. Then the version
  line above goes up.
- Tests in `tests/Ship.Tests/IntegrationContractTests.cs` pin everything on this page: they fail if a path stops
  answering or a metric name, type or label value changes.

## Public paths

Links to these pages always work. Each is a page on SHIP's own address (`Ship__Hosting__PublicUrl`), opened in the
browser; none takes parameters another app needs to send.

| Path | What it is | Signed in? |
|---|---|---|
| `/signin` | Sign in | No |
| `/forgot` | Forgot password: reset it with a code, security answers or an authenticator app | No |
| `/forgot-username` | Forgot username | No |
| `/password` | Change password (knowing the current one, even an expired one) | No (or yes, for the signed-in account) |
| `/register` | Create an account, when an admin turned self-registration on (otherwise it says it isn't available) | No |
| `/me` | My profile | Yes: SHIP asks to sign in first and comes back |

A home portal's "Forgot your password?", "Change your password" and "Create an account" links can point straight at
`/forgot`, `/password` and `/register`.

## Health

Both are anonymous plain-text `GET` endpoints on the website port, not rate-limited, not affected by
`Admin:AllowedNetworks` or extra host names, and never cached (`Cache-Control: no-store`).

| Path | Answers |
|---|---|
| `/healthz` | Liveness: `200` with `Healthy` while the portal process runs. Docker's `HEALTHCHECK` uses it |
| `/healthz/ready` | Readiness: `200` with `ready` while a broker is connected (or direct LDAP mode serves the portal), otherwise `503` with `not ready: broker not connected`. The same signal as `ship_broker_connected`: a connection, not an end-to-end sign-in test (in direct LDAP mode it doesn't reach the directory) |

## Metrics

Served at `/metrics` (Prometheus text format 0.0.4) only when an admin turns them on and protects them with a bearer
token, a list of networks or both. See [deployment.md](deployment.md#metrics).

| Metric | Type | Labels |
|---|---|---|
| `ship_broker_connected` | gauge | none. `1` while a broker (or direct LDAP mode) serves the portal, otherwise `0` |
| `ship_active_sessions` | gauge | none. Signed-in sessions used within the idle timeout |
| `ship_sign_ins_total` | counter | `method`: `password`, `entra`, `authenticator`; `outcome`: `success`, `next_step`, `refused`, `throttled`, `error` |
| `ship_recoveries_total` | counter | `method`: `email_code`, `push_code`, `questions`, `authenticator`; `outcome`: `success`, `next_step`, `refused`, `throttled`, `error` |
| `ship_recovery_resets_total` | counter | `outcome`: `success`, `refused`, `throttled`, `error` |

Every combination of label values is always published (starting at 0), so a dashboard never has to guess whether a
series exists. Label values only ever come from these lists: never usernames, addresses or anything from a request.
Counters start again at 0 when the portal restarts.

## Docking (contract version 2)

SHIP implements **Dock protocol 1, revision 1.1.0** (wire version 1) as an app: a home portal that implements the
protocol (a Dock host, for example HomePort) can show SHIP as one of its tabs. The protocol, the manifest schema and an
illustrative example based on SHIP's manifest are in [dock/](dock/protocol.md), unchanged from the protocol's canonical
copy.

Of 1.1.0's additions, SHIP doesn't yet offer surfaces, status reads, the framed-password exception, the manifest's
`agent` field or the theme `accent` (SHIP keeps its own accent). Its approval page doesn't yet show the browser
`permissions` a 1.1 host sends, and its docked layout (§2.8) hides SHIP's own bars and follows the host's light or dark
mode but doesn't yet use a transparent background or compact spacing. All are optional or SHOULDs, and coming, and two app rules are still open: an approval page that starts from a paired host's current approval on
re-approval (#340), and the "signed in as" notice for a host's `subject` hint (#341).

| Path | What it is | Signed in? |
|---|---|---|
| `/.well-known/dock-app.json` | SHIP's Dock manifest: static, public and the same for everyone (`application/json`, `Access-Control-Allow-Origin: *`, `Cache-Control: max-age=300`). It matches the illustrative [dock/example-dock-app.json](dock/example-dock-app.json) without the planned `surfaces`, `status` and `agent` fields and capabilities, and apart from `version` and `name` (the site name set in Settings) | No |
| `/connect/dock` | The pairing page a host opens top-level with the §10 parameters (`dock=1`, `host_origin`, `host_name`, `return_uri`, `state`, `capabilities`). A SHIP admin with a recent sign-in approves all or some capabilities; SHIP answers with a 303 to `return_uri` carrying `state`, `result` (`allowed`, `denied` or `error`) and the approved `capabilities`. Never framed | Yes, an admin |

What a host may rely on besides the protocol itself:
- **Paired hosts** are kept in the broker policy (`Dock` section), so pairing needs a SHIP admin and is audited. The CSP
  `frame-ancestors` is `'self'`, the origins in `Ship__Hosting__FrameAncestors` and the paired hosts. Those configured
  origins may frame SHIP but get no Dock messages.
- **Framed layout:** a page asked for as a frame (`Sec-Fetch-Dest: iframe`) by an allowed origin renders without SHIP's
  top bar. Until a host welcomes it (or without one), SHIP shows a slim row of its own sections.
- **Never in a frame:** pages that take a password (sign-in and its steps, change, forgotten and set password,
  registration) and pairing send `frame-ancestors 'none'` and `X-Frame-Options: DENY`. A frame asking for one gets a button
  that opens it in a popup at SHIP's own address; the popup tells the frame on a `BroadcastChannel` when it's done.
- **The §10 check:** a request for `/` without credentials and without `Sec-Fetch-Dest` (a host's server, not a browser)
  is sent to `/in-own-window?page=%2Fsignin`, the frameable sign-in button page, so its `frame-ancestors` is the one to
  read. Browsers still go to `/signin`.
- **Console:** the admin console and the helpdesk only for hosts allowed it at pairing, within `Ship__Hosting__FrameScope`.
  Settings, the setup wizard, Delegate control, BitLocker key search, creating, copying or importing users, kids' accounts, the "Wasn't me" link page, resetting someone else's password and revealing
  LAPS or BitLocker secrets always open in SHIP's own window.
- **Iframe:** the protocol's third-party sandbox set plus SHIP's `embed.sandbox` (`allow-downloads`, `allow-modals`), and
  `allow="clipboard-write"`. Dock 1.1 reserves `publickey-credentials-get` until a later revision defines passkeys in
  frames, so SHIP no longer asks for it.

## Sign-in provider: discovery and keys (contract version 3)

SHIP is becoming an OpenID Connect provider for other apps ([oidc-provider.md](oidc-provider.md)). This version publishes
where it is and its signing keys; sign-in itself (the authorization, token, userinfo and sign-out endpoints) arrives in a
later release. Both paths are anonymous `GET`s on SHIP's own address, answer `application/json` with
`Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`, are never framed, and need no session.
They answer `404` while the provider is off (no `OidcClients:Issuer` on the broker, an issuer that isn't exactly
`Ship__Hosting__PublicUrl`, or direct LDAP mode), and `503` when the broker can't be reached and the portal has no key set
from the last hour. Neither ever answers an empty key set.

| Path | What it is | Cached |
|---|---|---|
| `/.well-known/openid-configuration` | Discovery (OpenID Connect Discovery 1.0): `issuer` is `Ship__Hosting__PublicUrl` exactly; `jwks_uri`; the authorization, token, userinfo and end-session endpoints at `/oidc/authorize`, `/oidc/token`, `/oidc/userinfo` and `/oidc/logout` (`501` until sign-in arrives); `response_types_supported` `["code"]`, `grant_types_supported` `["authorization_code"]`, `subject_types_supported` `["public"]`, `id_token_signing_alg_values_supported` `["RS256"]`, `code_challenge_methods_supported` `["S256"]`, `token_endpoint_auth_methods_supported` `["client_secret_basic","client_secret_post"]`, `scopes_supported` `["openid","profile","email","groups"]`, `acr_values_supported` `["mfa","pwd"]`, `claims_supported`, and `backchannel_logout_supported` and `backchannel_logout_session_supported` `false` for now | `max-age=300` |
| `/oidc/jwks` | The signing keys (RFC 7517): every published RSA key (`use` `sig`, `alg` `RS256`), the current one first, plus an announced next key and replaced keys still in use. Each `kid` is the key's RFC 7638 thumbprint, which is what an app pins. The portal reads them from the broker at most once a minute | `max-age=60` |

## Signing in (suite profile)

The apps in the suite (SHIP, HomePort, Rigging and any that join) follow one written sign-in profile instead of sharing
a library: [suite/sign-in-profile.md](suite/sign-in-profile.md), with test vectors in
[suite/sign-in-vectors.json](suite/sign-in-vectors.json) that each app runs in its own tests. SHIP's tests check the LDAP
escaping and objectGUID vectors against SHIP's code. It isn't part of SHIP's contract version: it describes what an
app signing people in through SHIP (once SHIP is an OpenID Connect provider), Entra or LDAP should check.
