# Keeping SHIP sign-ins alive while people use an app (C30)

SHIP's half of the suite's session activity contract
([C30](https://github.com/joshlove007/OwnWaters/blob/main/docs/suite/session-activity.md)). A portal such as HomePort
frames SHIP's pages, so someone can work in the portal for an hour while SHIP sees nothing and its session goes idle
after 30 minutes. With this on, the portal's server tells SHIP which of the sessions SHIP gave it are still in use, and
SHIP moves their idle timer.

## Turning it on

It's off for every app. In **Settings**, **Apps (sign in with SHIP)**, tick **Keep SHIP sign-ins alive while people use
this app** for the app and save. The app needs a client secret. Turning it on or off is in the broker's log (8460) with
the admin's name, and off stops the app's very next call.

## The call

1. The app gets a token: `POST /oidc/token` with `grant_type=client_credentials`, `scope=ship.session.activity` and its
   client secret. An app that isn't allowed gets `unauthorized_client`. The token lasts five minutes and is good only for
   this call (userinfo and the directory feed refuse it, and this call refuses theirs with `403`).
2. It sends `POST /api/session/v1/activity` with `Authorization: Bearer <token>` and a JSON body:

   ```json
   { "version": 1, "sessions": [ { "sid": "<sid from the ID token>", "at": "2027-01-01T12:00:00Z" } ] }
   ```

Discovery lists the scope in `scopes_supported` and the address as `ship_session_activity_endpoint`.

## What SHIP does

For each `sid` (once, with its latest `at`):

- only a session SHIP gave that same app moves; another app's `sid`, an unknown one and an ended one move nothing;
- `at` counts no later than now, and one more than five minutes old moves nothing;
- only the idle timer moves: never the sign-in time, so it never counts as a "Confirm it's you", and never past the
  session's absolute end.

Every accepted call answers `204` with no body, so the app never learns which `sid` was live.

| Answer | When |
|---|---|
| `204` | Accepted, whatever it moved |
| `400 invalid_request` | Not JSON, not `application/json`, over 100 sessions, over 32 KiB, a `sid` or `at` missing, an `at` that isn't an RFC 3339 time in UTC with its offset (`Z` or `+00:00`) |
| `400 unsupported_version` | `version` isn't `1` |
| `401` | No token, or one that isn't live |
| `403 insufficient_scope` | A live SHIP token for something else |
| `404` | The provider is off, SHIP runs in direct LDAP mode, or an admin hasn't turned this on for the app |
| `429` | More than 20 calls a minute from the app (`Retry-After: 60`) |
| `503` | SHIP can't tell right now (`Retry-After: 30`) |

Every answer is `Cache-Control: no-store`, sets no cookie, has no CORS header and never redirects. Refused calls
(`400`, `401`, `403`, `429`) are counted and logged together at most once a minute (8464 on the portal).

## Signing in again in the same browser

When someone's SHIP session goes idle and they sign in again, SHIP starts a new session with a new `sid`, while the app
still holds the old one. SHIP links them (C30 §2): the browser keeps a `ship.chain` cookie (`__Host-` over https,
HttpOnly, 30 days), and the portal keeps the links in `session-chains.json` in its data folder for 30 days.

- **The same person signs in again:** the earlier sessions are linked to the new one. No logout token is sent, and an
  app's call with an earlier `sid` moves the newest session, if SHIP gave that app the earlier `sid`.
- **An earlier sign-in ends while the newest goes on** (signed out of it alone, on the sessions card): it leaves the
  chain, its apps get a logout token for its `sid`, and that `sid` no longer moves the newest session.
- **A password change keeps the session it was made from**: every other sign-in of the account's chains ends, also those
  no longer open, and each app is told of each `sid`; the kept session stays, wherever it was in its chain.
- **Someone else signs in in that browser:** the earlier person's sessions there end, and each app is sent a logout token
  for every `sid` of theirs it was given. Their old `sid`s move nothing.
- **A real end** (Sign out, an admin's sign-out, a password change, "Wasn't me"): every app is sent a logout token for
  every `sid` of the linked sessions it was given, not only the newest.

An idle timeout on its own still sends nothing. 8462 and 8463 on the portal say `session-chains.json` couldn't be read or
saved. When a save fails, the file is removed (or, if that fails too, marked with `session-chains.json.stale`) until a
save works again, so a restart never brings back links to sign-ins that were ended: it starts without them (8466), and
apps sign in again rather than renew.
