# Integration contract

Contract version 4 (version 3 plus the directory feed and the client credentials grant for it; nothing was removed or renamed)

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

SHIP implements **Dock protocol 1, revision 1.6.0** (wire version 1) as an app: a home portal that implements the
protocol (a Dock host, for example HomePort) can show SHIP as one of its tabs. The protocol, the manifest schema and an
illustrative example based on SHIP's manifest live in [OwnWaters-Dock](https://github.com/joshlove007/OwnWaters-Dock); [dock/](dock/README.md)
says which commit SHIP was built against.

Of the additions in 1.1.0, 1.2.0 and 1.3.0, SHIP offers the framed-password exception (§12.2, per host: "Account and password
pages") and, with the console too, everything working inside a host (1.3, per host: "Everything works inside <host>",
below), shows the browser `permissions` a 1.1 host sends on its approval page, starts re-approval from a paired host's
current approval (§10.9), docks with a transparent background and compact spacing (§2.8), and offers status reads (§8.4,
below). With `theme` granted it follows the host's `accent` on the page (validated, derived with SHIP's own contrast
rules, never saved), and when the welcome's `subject` names someone other than the person signed in to SHIP, it shows
"You're signed in to SHIP as" with "Switch account" instead of the page (A18; a hint only, and only for a session whose
ticket carries the objectGUID). Its manifest lists the `surfaces` (`account.profile`, `account.security`, `admin.user`,
which takes a `user` subject, and `admin.group`, which takes a `group` subject) and its `manage` links, and its pairing
page approves each surface per host (the two admin ones only with the admin console allowed too); the surface pages are described below. It doesn't yet offer badges without a frame
(§8.5) or the manifest's `agent` field; those are optional and coming. Its manifest says `hostGate: "refused"`: SHIP is
never docked through a host's own gate, and a pairing request carrying `gated=1` (§10.3) is answered `result=denied`.

| Path | What it is | Signed in? |
|---|---|---|
| `/.well-known/dock-app.json` | SHIP's Dock manifest: static, public and the same for everyone (`application/json`, `Access-Control-Allow-Origin: *`, `Cache-Control: max-age=300`). It matches the illustrative [example-dock-app.json](https://github.com/joshlove007/OwnWaters-Dock/blob/main/example-dock-app.json) without the planned `badges` and `agent` fields and capabilities, and the optional section icons, and apart from `version` and `name` (the site name set in Settings). Its sections differ too: SHIP has no `home` section (framed, Home goes on to another page) and adds `family` (My family, for parents) after `me` | No |
| `/api/dock/v1/status?ids=…` | Dock status reads (§8.4), the manifest's `status.path`, from a paired host's page in the person's browser. The preflight (`OPTIONS`) gets CORS headers (the exact origin, credentials, `GET`, `Dock-Request`, `Vary: Origin`) only for an exact paired origin granted `status` asking for `GET` with only `dock-request`. The `GET` needs `Dock-Request: 1` and `Sec-Fetch-Site: same-site` from such an origin (otherwise `400`), a SHIP session (otherwise `401`), and keeps to 30 a minute per session (`429` with `Retry-After`); every answer to a granted origin carries the CORS headers (and `Access-Control-Expose-Headers: Retry-After`), and all are `Cache-Control: no-store`. `ids` is `self` or 1 to 100 lower-case objectGUIDs separated by commas; anything else, or another parameter, is `400`. `self` answers for anyone signed in; other accounts only for an admin, or the helpdesk for accounts it may act on, and only when the host may show the console; any other id is simply absent. The answer is `{ "users": [ … ] }` with only `id`, `locked`, `disabled`, `passwordExpiresAt` (RFC 3339 UTC or `"never"`), `mustChangePassword`, `recoveryReady`, `mfaEnrolled` (an authenticator app), `lastSignIn` (`YYYY-MM-DD`, from `lastLogonTimestamp`, approximate) and `protected`; a field SHIP couldn't read is left out. Beside `users`, `mfaAvailable` (C12, additive; OwnWaters `docs/suite/dock-status-mfa.md`) is `true` when SHIP offers a second factor at sign-in (authenticator apps that sign-in asks for, which passkeys can stand in for), `false` when it offers none, and left out when unknown; it's a display hint only, with no claim twin. With `false`, a host replaces its per-person "No MFA" warnings with one warning that SHIP doesn't offer a second factor | Yes |
| `/connect/dock` | The pairing page a host opens top-level with the §10 parameters (`dock=1`, `host_origin`, `host_name`, `return_uri`, `state`, `capabilities`, and since 1.1 `surfaces`). A SHIP admin with a recent sign-in approves all or some capabilities, and each surface the host asked for (only with `surfaces` approved, and `admin.user` and `admin.group` only with the admin console allowed), and separately the console, account and password pages and "Everything works inside <host>" (unticked unless it already has it); SHIP answers with a 303 to `return_uri` carrying `state`, `result` (`allowed`, `denied` or `error`), the approved `capabilities` and, when the host asked for the `surfaces` capability, the approved `surfaces` (possibly empty), and on every allowed answer `fullApp=1` or `0` (whether everything works inside that exact host; re-approval keeps what's stored). For a host already paired the page starts from its current approval (§10.9): capabilities, surfaces, directory search, the console and the account and password pages as stored, and anything newly asked for unticked; `denied` or `error` leave the pairing as it was. An optional `permissions` parameter (Dock 1.1) is shown to the admin as the features the frame will be allowed, and never sent back. A request carrying `gated` (Dock 1.2 §10.3, `gated=1`) is answered `result=denied` at once, before any sign-in: SHIP is never docked through a host's own gate. Never framed | Yes, an admin |

**Saves** (Dock 1.5, the `changes` capability, approved per host; a host paired before SHIP had it gets it by re-approval).
After a save commits, the docked tab or surface frame that made it sends `dock:changed` with exactly `dock`, `type`, `kind`
(`user` or `group`) and the object's lower-case objectGUID: admin console, helpdesk, family and import or bulk changes, and
the signed-in person's own profile, photo, password, security questions and authenticator. A membership change names the
group, deletes count, and one action sends one hint even when it changed many objects. At most 2 a second per frame; the latest
unsent hint is kept and sent when it may be. A directory without objectGUID (OpenLDAP) never sends it. Changes made where
no objectGUID is known to the page (forgotten-password reset, a set-password link, a password changed while signed out) and
deleting or moving an OU without naming a user or group send none, so a host still reads on its own schedule. SHIP also
expires the directory feed's cached read after every change it makes (below), so the host's next read is fresh.

**Surfaces** (§8.3). Each surface page lists in its `frame-ancestors` only the paired hosts granted the `surfaces`
capability and that surface (and, for `admin.user` and `admin.group`, the admin console), and always renders the docked layout: no app bar
or slim row, a transparent background, compact. It does its own handshake (`dock:hello` with `surfaces`, `theme` and `changes` to the
hosts granted it), then sends `dock:resize` with its content height in whole CSS pixels when that changes (at most 10 a
second, dialogs included), and `dock:open` for links to SHIP's other pages (at most 2 a second); the pages a host can't
send the docked tab to open at the top level instead. It shows nothing until a welcome from a host granted it arrives,
and after 2 seconds without one its signed-out or neutral state. Without a SHIP session it shows "Sign in to SHIP": in
the frame for a host with "Account and password pages" (judged from the welcome's origin), otherwise a button that opens
sign-in in SHIP's own window.
- `account.profile`: the person's photo and editable contact details, as on My profile.
- `account.security`: their password (changed in place for a host with "Account and password pages", otherwise in SHIP's
  own window) and when it expires, the ways to prove it's them, security questions, authenticator app and recovery codes.
- `admin.user`: takes `dock:context`'s `subject` (`kind: "user"`, a lower-case objectGUID) as a hint, and reads it as
  the signed-in SHIP admin through the same read as `/admin/users/{id}`. A subject they can't read, or that doesn't
  exist, shows "Not available here", as does anyone who isn't a SHIP admin. It shows the user's status and unlock,
  enable or disable, password reset, authenticator reset and Groups (which opens SHIP's tab), with the user page's rules,
  click guard and step-up. Protected and system accounts are read-only, with "Manage in SHIP" opening their page: in SHIP's
  docked tab for a host where everything works, otherwise in SHIP's own window.
- `admin.group` (Dock 1.4): takes a `subject` of `kind: "group"`, a group's lower-case objectGUID, and reads it like
  `/admin/objects/{id}`. Anything they can't read, that doesn't exist or isn't a group shows "Not available here". It shows
  the group's type, scope, description and direct member count, with Members and "Manage in SHIP" opening its page; nothing
  changes from the surface itself. Protected and system groups, and on the Linux broker those in `DirectLdap:ProtectedGroups` or leading to one, get only
  "Manage in SHIP".
- Opened in SHIP's own window, a surface page goes to the full page instead (`/me`, `/admin/users`, `/admin/groups`).

**Manage links** (Dock 1.4 §11.5). The manifest's `manage` object lets a host's admin pages link to SHIP:
`user` is `/admin/users/{id}` and `group` is `/admin/objects/{id}` (`{id}` is the objectGUID), `users/new` is
`/admin/new/user`, `groups/new` is `/admin/new/group` and `apps/connect` is `/admin/apps/connect`. They are links only: each page checks the signed-in admin's own
rights and changes nothing by being opened. In the portal's direct LDAP mode, whose console is users only, the manifest has just the `user` link and no `admin.group`
surface.

What a host may rely on besides the protocol itself:
- **Paired hosts** are kept in the broker policy (`Dock` section), so pairing needs a SHIP admin and is audited. The CSP
  `frame-ancestors` is `'self'`, the origins in `Ship__Hosting__FrameAncestors` and the paired hosts. Those configured
  origins may frame SHIP but get no Dock messages.
- **Framed layout:** a page asked for as a frame (`Sec-Fetch-Dest: iframe`) by an allowed origin renders without SHIP's
  top bar. Until a host welcomes it (or without one), SHIP shows a slim row of its own sections, with My family for a
  parent. There's no Home section:
  framed, Home goes on to the Overview for an admin (the helpdesk for helpdesk staff) when the host showing it may show the
  console, My family for a parent, and My profile for everyone else.
- **Pages that take a password** (sign-in and its steps, change, forgotten and set password, registration) list in their
  `frame-ancestors` only the paired hosts an admin allowed "Account and password pages" (`AccountPages` in the `Dock`
  section; `'none'` and `X-Frame-Options: DENY` when there are none). A frame asking for one gets the button page
  (`/in-own-window`) unless the frame said which host it's in and that host is allowed them. For such a host SHIP's
  frame.js loads the page itself at once (after the host's welcome, or from `location.ancestorOrigins`); any other host's
  frame keeps the button, which opens the page in a popup at SHIP's own address and hears back on a `BroadcastChannel`.
- **The host hint:** a framed page SHIP loads by itself (a link, a redirect after sign-in) sends the host it's in as the
  `ship-frame-host` cookie (path `/`, `SameSite=Strict`). It's only read on the frame's own navigations
  (`Sec-Fetch-Site: same-origin`), and when it names a host allowed that page, the page's `frame-ancestors` names that host
  alone. It grants nothing by itself; a host never needs to set it.
- **Never in a frame:** pairing and the `/auth` endpoints (Microsoft sign-in, sign-out) send `frame-ancestors 'none'`.
- **The §10 check:** a request for `/` without credentials and without `Sec-Fetch-Dest` (a host's server, not a browser)
  is sent to `/in-own-window?page=%2Fsignin`, the frameable sign-in button page, so its `frame-ancestors` is the one to
  read. Browsers still go to `/signin`.
- **A page this frame may not show:** when a frame asks for Settings, setup, the admin console or the helpdesk and SHIP
  can tell the browser would refuse it (no host may frame it, or the host named by the `Referer` or the host hint may not),
  SHIP redirects to `/in-own-window?page=<path and query>` instead of leaving the frame blank. That page shows only a note
  and "Open in a new tab", which opens the original path at SHIP's own address. It has no other actions and never loads
  the refused page into the frame. The link's path has no encoded or dot segments, the query is dropped except `tab`, and
  the page sends `Referrer-Policy: no-referrer`. `HEAD` is redirected like `GET`. This is SHIP's own behaviour: nothing in
  the Dock protocol changes.
- **Console:** the admin console and the helpdesk only for hosts allowed it at pairing, within `Ship__Hosting__FrameScope`.
  For hosts allowed both the console and the account and password pages, also password resets for others, creating and
  copying users, kids' accounts and the Settings sections that don't change trust.
- **Everything works inside** (Dock 1.3): per host, the SHIP admin's own `FullApp` choice ("Everything works inside
  <host>" on the pairing page and in Docking settings). It counts only with both grants and `FrameScope=All`, is off for a
  new host until the admin ticks it (a host's request can't ask for it), and pairings an admin made with both grants before
  it existed have it turned on once by the broker (event 8010). For such a host every page and action of SHIP works in the
  frame: all of Settings (bare `/settings` included), the setup wizard and `/setup`, Delegate control, BitLocker key search,
  importing users, the "Wasn't me" link page, revealing LAPS and BitLocker secrets, deleting, renaming and restoring
  objects and bulk changes, and Settings is one of SHIP's sections and search results. Those pages list only such hosts in
  their `frame-ancestors`, with the host hint and welcome rules below. Right before a dangerous change (trust settings,
  delegation, secret reveals, delete, rename, restore, bulk, import) SHIP asks for a current authenticator code, or the
  password for someone without an authenticator app, and records the change with the host (event 8028). Dialogs can stay
  open, so the host's grant is checked (and, for changes the portal makes itself, that the person is still an admin with a
  recent sign-in) after the last one, right before the change; a "Wasn't me" form left open in a frame does nothing once
  its host loses this. Only pairing (`/connect/dock`) and the `/auth` and `/oidc` endpoints (including Microsoft sign-in, which
  stays a popup that returns to the same page) stay out of the frame. A browser never offers to install SHIP (PWA) from a
  frame, and after the broker is unpaired or direct LDAP turned off, the pairings (kept in the broker policy) are gone
  within five minutes, so setup finishes in SHIP's own window.
  - **Told to the host:** `dock:hello` carries `fullApp` for the exact host it's sent to (a hint, never a grant). Such a
    host may also send `dock:navigate` to sign-in, registration, reset, setup, trust settings and the "Wasn't me" page;
    pairing, third-party sign-in, sign-out, `/oidc` and addresses with `do` stay refused. What only such a host gets waits
    for its `dock:welcome`; without one nothing widens.
  - **Security phrase:** SHIP makes one up for each such host (three words, no setup step), shows it in Settings, Docking
    (where an admin can change it) and, to SHIP admins, on trust, setup, admin, profile and password pages and step-up
    dialogs inside that host, with the host's name and, on Settings, Docking, a note that changes there affect the portal
    in use. It can't be dismissed on the page and is never sent to a host: not in messages, addresses or titles. The "Wasn't
    me" link page, which has no live session, shows no phrase. An admin can switch the whole banner off for a host in
    Settings, Docking ("Show the security phrase inside the portal", on by default); inside that host there's then no
    in-frame identity cue (Dock §12.2) at all.
  - **MFA isn't lowered:** the authenticator app (or, without one, the password) asked for at the top level is asked for
    in the frame; an authenticator SHIP can't read refuses the action. Microsoft's own MFA happens in its popup.
- **Without it**, the setup wizard, Delegate control, BitLocker key search, importing users, the "Wasn't me" link page,
  revealing LAPS or BitLocker secrets, deleting, renaming or restoring objects, bulk changes and the trust Settings
  (Docking, Directory admin, Sign in with Microsoft, Authenticator app, Audit forwarding, General, Notifications, the broker
  or Direct LDAP connection, Import from PWM) open in SHIP's own window.
- **Addresses SHIP tells a host** (`dock:location`, `dock:open`) never carry a token or secret: pages that sign in, take a
  password, carry a link's token (`set-password`, "Wasn't me"), pairing, `/auth`, `/oidc` and setup give their path alone;
  other pages keep only listed query values (search, tab, page and filters), so `code`, `state`, `id_token_hint`,
  `ship_reauth`, tokens and anything added later are withheld. Fragments are never sent.
- **Inside a frame** (Dock 1.6 §12.2, A26) sensitive buttons only take a click a person made, with the frame focused, and
  the button together with the words that say what it does and to whom (the nearest element around it with words of its
  own, or one marked `data-guard-region`; for a card taller than the frame, the button and the nearest words before it)
  wholly in sight for at least 500 ms (IntersectionObserver v2 where the browser has it). A pointer click also needs the
  pointer over the button for 500 ms, and a keyboard press 500 ms of focus on it; a touch tap can't show that, which stays a
  residual risk. No sensitive button is a form's default button (Enter in a field submits nothing) or autofocused. A host
  must not cover, fade, filter or transform SHIP's frame (or what holds it) while it's in use: the browser then reports the
  buttons as not visible and they keep asking to click again.
- **The server checks the guard:** when the guard lets a click through, the page's own script tells SHIP's server, and in a
  frame SHIP sends a sensitive change only with that pass, one per click. A change without one (a missing report, an old
  one, a second change on the same click's pass) isn't sent: "Nothing was changed". Which operations are sensitive is an
  explicit list, and anything not known to be harmless counts as sensitive.
- **Confirm it's you in a frame** follows SHIP's own setting exactly as at the top level (the suite standard): with it Off,
  a frame asks nothing more than SHIP's own window would, and groups set to Every time still ask every time. The confirm
  runs inline, in the frame, and counts like one at the top level. A password is only typed into the frame of a host
  allowed the account and password pages. Without IntersectionObserver v2 (Firefox, Safari) every guarded click asks anew
  for an authenticator code, or the current password when the person has no authenticator app, whatever the setting: an
  earlier confirm doesn't count, and this one isn't recorded as a confirm.
- **The welcome decides (Dock 1.1 §12.2):** on pages several hosts may frame, setting someone else's password runs in the
  frame only once a `dock:welcome` came from a host allowed both the console and the account and password pages, checked
  against the pairings as they are now. Before that, or for any other host, SHIP opens it in its own window. The actions
  only a host where everything works may do (above) wait for its welcome the same way. Pages reached by client-side
  navigation inside a frame show "Open in a new tab" when the frame's CSP didn't cover them.
- **Docked chrome:** once a host that shows SHIP's sections welcomes a page, the slim row goes and a small footer keeps
  "Signed in as" and Sign out (and the theme, unless the host sets it). It has no "Open in a new tab", since the host
  offers its own (Dock H11), and no "Signed in as" when the welcome's `subject` is the person signed in to SHIP. Once a
  host allowed the account and password pages welcomes a page, SHIP also drops "Signed in as" and its app tiles, and puts
  Sign out on My profile.
- **Always open inside** (off unless an admin turns it on for one host, `OpenInside`): a browser tab loading one of SHIP's
  everyday pages (Home, My profile, People, My family, helpdesk, admin console) gets a short page with a **Stay here**
  link which, after 3 seconds, goes to the host's origin followed
  by its stored SHIP tab path (`Tab`, default `/tab/SHIP`) and `?at=` with the page's path and query, percent-encoded, plus
  an empty fragment. The host opens that page in its SHIP tab (and should survive its own sign-in). Where everything works
  inside that host, every SHIP page goes, Settings and setup included (Change password only for someone signed in to SHIP);
  sign-in and its steps, forgotten password or username, registration, set-password and "Wasn't me" links, surfaces and
  SHIP's frame pages stay. It only happens for
  pages the host may send the frame to, never with a query holding anything but the pages' own tabs, searches and filters,
  never for a load whose `Referer` is the host or SHIP or the first one after signing in on SHIP, and not for the same page again within 15 seconds; `?standalone=1`
  or `dock_standalone=1` (Dock 1.3 §9.1) turns it off for the browser session. A `dock:welcome` value (`host.tab`, `host.tabPath`) never causes a redirect. A host
  should link to SHIP's own address when it means SHIP by itself.
- **Iframe:** the protocol's third-party sandbox set plus SHIP's `embed.sandbox` (`allow-downloads`, `allow-modals`), and
  `allow="clipboard-write"`. Dock 1.1 reserves `publickey-credentials-get` until a later revision defines passkeys in
  frames, so SHIP no longer asks for it.

## Sign-in provider: discovery and keys (contract version 3)

SHIP is an OpenID Connect provider for other apps ([oidc-provider.md](oidc-provider.md)). This section pins where it is
and its signing keys. The code flow, userinfo, the picture and sign-out (`/oidc/authorize`, `/oidc/token`,
`/oidc/userinfo`, `/oidc/picture` and `/oidc/logout`) are described in
[oidc-provider.md](oidc-provider.md#signing-in-to-an-app). The two paths below are anonymous `GET`s on SHIP's own address, answer `application/json` with
`Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`, are never framed, and need no session.
They answer `404` while the provider is off (no `OidcClients:Issuer` on the broker, an issuer that isn't exactly
`Ship__Hosting__PublicUrl`, or direct LDAP mode), and `503` when the broker can't be reached and the portal has no key set
from the last hour. Neither ever answers an empty key set.

| Path | What it is | Cached |
|---|---|---|
| `/.well-known/openid-configuration` | Discovery (OpenID Connect Discovery 1.0): `issuer` is `Ship__Hosting__PublicUrl` exactly; `jwks_uri`; the authorization, token, userinfo and end-session endpoints at `/oidc/authorize`, `/oidc/token`, `/oidc/userinfo` and `/oidc/logout`; `response_types_supported` `["code"]`, `response_modes_supported` `["query"]`, `authorization_response_iss_parameter_supported` `true`, `grant_types_supported` `["authorization_code","client_credentials"]` (the second only for the directory feed), `subject_types_supported` `["public"]`, `id_token_signing_alg_values_supported` `["RS256"]`, `code_challenge_methods_supported` `["S256"]`, `token_endpoint_auth_methods_supported` `["client_secret_basic","client_secret_post"]`, `scopes_supported` `["openid","profile","email","groups"]`, `acr_values_supported` `["mfa","pwd"]`, `claims_supported`, `request_parameter_supported` and `request_uri_parameter_supported` `false`, and `backchannel_logout_supported` and `backchannel_logout_session_supported` `false` for now | `max-age=300` |
| `/oidc/jwks` | The signing keys (RFC 7517): every published RSA key (`use` `sig`, `alg` `RS256`), the current one first, plus an announced next key and replaced keys still in use. Each `kid` is the key's RFC 7638 thumbprint, which is what an app pins. The portal reads them from the broker at most once a minute | `max-age=60` |

## Directory feed (contract version 4)

A read-only copy of the people and groups an app may see, for an app that keeps its own user and group tables (HomePort first),
keyed by `objectGUID`, with paging, an opaque change cursor and removals, and (C24 revision 1.1, additive) an optional `kind` on
people that aren't people (`service`, `system`; left out for a person). The full contract is [directory-feed.md](directory-feed.md)
(suite contract C24); this section pins the paths. An app asks for a token with the **client credentials grant** at
`POST /oidc/token` (`scope=ship.directory.read`, its own client secret as for the code flow); an admin turns that on per app in
Settings, Apps, and it's off by default. The token (opaque, five minutes, feed only) goes in `Authorization: Bearer`.

| Path | What it is | Needs |
|---|---|---|
| `/api/directory/v1/snapshot` | `GET ?page=&limit=`: every person and group the app sees, in pages of 1 to 500 (default 200). `{ "items": [...], "next": "…" or null, "cursor": "…", "totals": { "people": n, "groups": n } }` | The feed token |
| `/api/directory/v1/changes` | `GET ?cursor=&limit=`: what changed since the cursor, removals included. `{ "items": [...], "cursor": "…", "more": true or false }` | The feed token |

Both answer `application/json` with `Cache-Control: no-store` and no CORS headers (they're for an app's server, not a browser). A token that
is missing, bad or expired is `401`, an app whose feed was turned off is `403`, a cursor or page SHIP can't vouch for is `410` with
`{ "error": "resync_required", "reason": "filter_changed" or "cursor_expired" }` (start with a snapshot), a malformed request `400`,
over the limit (120 a minute for one app) `429` with `Retry-After`, and `503` when there's no complete answer:
`{ "error": "group_unresolved" }` (with `Retry-After`) when a group the app's settings name doesn't resolve to exactly one group, else
`temporarily_unavailable`. Both answer `404` while the provider is off and in direct LDAP mode; the Linux broker has no reader for the
feed yet and answers `503`.

## Signing in (suite profile)

The apps in the suite (SHIP, HomePort, Rigging and any that join) follow one written sign-in profile instead of sharing
a library: [the sign-in profile](https://github.com/joshlove007/OwnWaters/blob/main/docs/suite/sign-in-profile.md) in OwnWaters, with test vectors in
[sign-in-vectors.json](https://github.com/joshlove007/OwnWaters/blob/main/docs/suite/sign-in-vectors.json) that each app runs in its own tests. SHIP's tests check the LDAP
escaping and objectGUID vectors against SHIP's code. It isn't part of SHIP's contract version: it describes what an
app signing people in through SHIP (once SHIP is an OpenID Connect provider), Entra or LDAP should check.
