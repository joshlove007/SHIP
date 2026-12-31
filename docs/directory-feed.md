# Directory feed (suite contract C24)

**Status: Draft, implementation in #404 to #406** (the broker's reads, the per-app switch and the client credentials grant, then
the two endpoints). The Suite chat signed off on this contract. When the endpoints land, the
[integration contract](integration-contract.md) goes to version 4 and pins their paths. Still to come after that: `lockedUntil` in the
people items (it needs the lockout duration work from Dock status), the Logbook event when an app gains or loses the scope (Logbook
sending isn't built), and HomePort's side.

A read-only copy of the directory's people and groups, for an app that keeps its own user and group tables (HomePort first),
so it can show who's who and end sessions when someone is disabled or locked. It sits next to
[integration-contract.md](integration-contract.md) (C9) and [oidc-provider.md](oidc-provider.md) (C11), and follows the same
rule as the sign-in: **an app never sees more than its own sign-in would show it.**

## Rules

- **Read-only.** Nothing in this feed, and nothing its credential can reach, writes to the directory, to SHIP's settings or to
  a person's account. There's no write scope to ask for.
- **`objectGUID` is the key everywhere**, as in the sign-in profile (§2.4, §6): lower case, 36 characters, in the byte order
  Windows and .NET use. Names, usernames and emails are display text, never keys, and may change or repeat.
- **Same filter as the groups claim.** Which groups the feed shows comes from the same client's `GroupClaimFilter` as the OIDC
  `groups` claim, and which people from the same client's `AllowedGroups`, so the feed and the sign-in can't disagree.
- **Fail closed.** If SHIP can't read part of a page (a group's members, a person's state), that call answers `503`. It never
  sends a list that looks complete but isn't.
- **Additive.** New fields may appear; apps ignore fields they don't know. Nothing is renamed or removed within version 1.

## Who may read it, and how

**One credential the app already has: its sign-in registration** (its OIDC client id and secret, in Settings, Apps). No new
secret exists, and there's nothing new to rotate.

The Suite chat agreed to this: the consumer's existing SHIP sign-in client, with the client credentials grant and the
`ship.directory.read` scope. (Dock pairing holds no credential, by design, so it can't carry this.)

- **Confidential clients only.** Only a client with a secret (one SHIP made, hashed at SHIP) can have the scope. A public or
  PKCE-only client can't, and the token endpoint refuses `client_credentials` for it. The token stays on the consumer's server:
  it never goes to a browser, to a Dock frame or to a page, and a Dock host's browser code never calls these paths.
- **Off by default, one click.** A SHIP admin turns it on **per client** in Settings, Apps ("Directory feed (read-only)"), with
  one click in SHIP's UI, never in config. It needs the client to have a `GroupClaimFilter`, and the page says what the client
  will be able to read. **Turning it off revokes access at the next token:** no new token is made, and a token already
  made stops working within its five minutes (SHIP checks the setting on every feed call too, so it ends at once).
- **Audited.** Turning it on or off, every token it grants or refuses, and every feed read are recorded in SHIP's own audit
  log (who or which client, what, how many items, never what was in them). When SHIP's Logbook sending (suite contract C5) is
  built, a client gaining or losing the scope also goes there as an event; until then that is a follow-up, and the audit log
  is the record.
- The app asks for a token at the token endpoint with the **client credentials grant**: `POST /oidc/token`,
  `grant_type=client_credentials`, `scope=ship.directory.read`, authenticating as for the code flow (HTTP Basic or form
  fields). The answer is `{ "access_token", "token_type": "Bearer", "expires_in": 300, "scope" }`. The token is opaque, lives in
  the portal's memory for five minutes, and is **bound to the feed**: it's for that client, that scope and the feed's own
  audience (`/api/directory/v1`) only, and userinfo and everything else refuse it. There's no refresh token; a restart means
  asking again.
- Every feed call sends `Authorization: Bearer <token>`.
- Errors: `401` (no, bad or expired token; `WWW-Authenticate: Bearer`), `403` (the app isn't allowed the feed, or the token isn't
  for this scope), `404` (provider or feed off), `429` (with `Retry-After`), `503` (SHIP can't read the directory now). All
  answers are `Cache-Control: no-store` and `application/json`, are never framed, and carry no CORS headers: the feed is for an
  app's server, not a browser.

## What it shows

### People

`{ "type": "user", "id", "username", "displayName", "email", "enabled", "locked", "lockedUntil"?, "changedAt" }`

| Field | Meaning |
|---|---|
| `id` | The account's `objectGUID`, the same value as the sign-in's `sub` |
| `username` | `sAMAccountName`, as the `preferred_username` claim |
| `displayName` | The account's display name, or null |
| `email` | `mail`, or null. Not verified (the sign-in's `email_verified` rule applies) |
| `enabled` | The account isn't disabled |
| `locked` | Locked out now |
| `lockedUntil` | When the lockout ends by itself, when known (RFC 3339 UTC, as in Dock status). Absent for "until an admin unlocks it" and when unknown. A lockout that times out changes nothing in the directory, so an app treats `locked` as false once `lockedUntil` has passed |
| `changedAt` | When SHIP last saw the entry change (RFC 3339 UTC), for display. Ordering is by the cursor |

Never in the feed: passwords or hashes, security answers, authenticator or recovery details, phone numbers, addresses, photos,
the groups a person is in beyond the groups below, or any attribute beyond this table.

**Who's in it:** the people who may sign in to the app (members of its `AllowedGroups`, nested membership counting, or everyone
who can sign in to SHIP when the app is open to everyone), except accounts SHIP never lets a portal manage (`krbtgt`). A person
who stops qualifying (removed from the allowed groups) is sent as a removal, like a deletion, with `"reason": "out-of-scope"`.

### Groups

`{ "type": "group", "id", "name", "members": [ id… ], "memberGroups": [ id… ], "hidden"? }`

- **Only the groups in the app's `GroupClaimFilter`** are listed with a name. Matching is the groups claim's: by name, ASCII
  case-insensitive, no trimming.
- **`members`** are the people in the feed (above) who are **direct** members of the group, plus those whose **primary group**
  it is (normally Domain Users; Active Directory leaves them out of the group's `member` list, but the sign-in counts them).
  **`memberGroups`** are its **direct** nested groups. **The app expands nested groups itself:** a person is in a group when they're in its `members`, or in those of any
  group reachable through `memberGroups` (with a guard against cycles). SHIP doesn't flatten them, so a large nested tree
  isn't copied into every parent.
- **Hidden helper groups.** A nested group the filter doesn't list is still needed to expand membership correctly, so it
  appears as `{ "type": "group", "id", "name": null, "hidden": true, "members", "memberGroups" }`: an id and structure, **never
  a name**. An app can't tell what it is and has no reason to show it. People appear in one only if they're in the feed.
- A group that stops being listed (the admin took it out of the filter) is sent as a removal with `"reason": "out-of-scope"`.

### Removals

`{ "type": "user" | "group", "id", "deleted": true, "reason"?: "deleted" | "out-of-scope" }`

A deleted object is sent as a removal for as long as the cursor stays valid (below), so an app that was offline for a while
still hears about it. The app removes everything it keeps under that `id` and ends the person's sessions.

## Reading it

All calls are `GET` under `/api/directory/v1` and answer `200` with JSON.

| Path | Purpose |
|---|---|
| `/snapshot?page=&limit=` | **Full resync.** Every person and group in scope, in pages. `limit` is 1 to 500 (default 200). Each answer is `{ "items": [...], "next": "<page token>" or null, "cursor": "<cursor>" }`. `page` is the `next` of the call before. `cursor` is the same on every page of one snapshot: SHIP takes it **before** reading the first page, so changes made while the app pages are in the first `changes` read. Items are idempotent upserts by `id`. After the last page (`next` is null) the app deletes anything it holds that the snapshot didn't send, then starts `changes` from `cursor` |
| `/changes?cursor=&limit=` | **What changed since `cursor`:** items in the same shapes, removals included. The answer is `{ "items": [...], "cursor": "<new cursor>", "more": true or false }`. While `more` is true the app calls again at once with the new cursor. When it's false the app waits (it may poll every 15 to 30 seconds) and calls again with the new cursor. Reusing a cursor is safe: the same cursor gives the same items again, and an app that processes items twice ends in the same state |

- **The cursor is opaque.** An app stores it as it is and never builds, reads or compares one. `changes` without a `cursor` is
  `400`: the start is always a snapshot.
- **Full resync needed.** A cursor that's too old (SHIP keeps changes for 24 hours), isn't one SHIP made, or belongs to
  an earlier arrangement (the admin changed the app's allowed groups or group filter, or the SHIP broker restarted: it keeps its
  comparison in memory) gets **`410 Gone`** with `{ "error": "resync_required" }`. The app then runs `snapshot` and carries on from
  its cursor. It never guesses.
- **Order.** Within a call a group may come before the people it names, or the other way round. An app resolves `id`
  references after the call, not during it. A change to someone's enabled or locked state is always its own item, so an app can
  end sessions as soon as it reads `enabled: false` or `locked: true`.
- **Quickly.** SHIP reads the directory when asked (no cache older than 10 seconds), so a disable or lockout shows in the next
  `changes` call after it reached the domain controller SHIP reads. An app that must react within a minute polls every 15 to
  30 seconds. A calls-per-minute limit applies per app (`429` with `Retry-After`).
- **Audit.** Each call is recorded (the app, the call, how many items), never what was in it.

## Building it (small steps, each its own PR)

1. This document.
2. The broker reads: SHIP reads every person and group (at most every 10 seconds), works out what the app sees and compares it
   with the last read, so a change is whatever differs, with no dependence on a directory's change counters. The cursor and the
   `410` rules are kept in memory, tested against a fake directory. The reads sit
   behind an interface (`IDirectoryFeedSource`) so another kind of broker can implement them too. No portal endpoints yet.
3. The app's switch in Settings, Apps, and the `client_credentials` grant for `ship.directory.read`.
4. `/api/directory/v1/snapshot` and `/changes` on the portal. Then the integration contract goes to version 4 and
   `IntegrationContractTests` pin the paths.
5. HomePort's consumer, in HomePort's repo.

## Not here

Writes of any kind; creating people or groups; passwords; computer and device objects; a push or webhook (the app polls); and
a per-person group list (an app builds that from group membership). Direct LDAP mode and OpenLDAP aren't covered by the first
version: the feed answers `404` there.
