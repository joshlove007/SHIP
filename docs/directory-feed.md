# Directory feed (suite contract C24)

The Suite chat signed off on this contract. It is version 4 of the [integration contract](integration-contract.md), which pins its
paths. Not built yet: `lockedUntil` in the people items (`locked` itself is right without it, below), the Logbook event when an app
gains or loses the scope (Logbook sending isn't built), and HomePort's side.

**Revision 1.1** (additive, signed off by Suite; the text is in OwnWaters `docs/suite/directory-feed-kind.md`) adds an optional
`kind` on people, below. Nothing was removed or renamed, and an app that ignores it sees the feed exactly as before.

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
- **A group that can't be resolved is an error, never a removal.** Every group the app's settings name (who may sign in, and
  `GroupClaimFilter`) must resolve to exactly one group. One that was renamed, deleted or never existed makes every call answer
  `503` with `{ "error": "group_unresolved" }` and no data. The app keeps what it has and tries again. An admin puts the group's
  name back, or corrects the app's settings in Settings, Apps (which is a `filter_changed` resync, below). Sign-in is affected
  less: people in another of the app's allowed groups still sign in while one of them is missing, and a missing
  `GroupClaimFilter` group only refuses sign-ins that ask for the `groups` scope.
  **While the feed answers `group_unresolved`, disables and lockouts don't reach the app.** The answer has `Retry-After: 60`, as
  only an admin can put it right. It never names the group: Settings,
  Apps shows a warning with the app and the group, at the top and on the app itself (as of the app's last read), and the broker's
  log has it too (event 8457).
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
- The token endpoint's errors, as `{ "error": … }`: `invalid_client` (`401`: an unknown app or a wrong secret, and an app with no
  secret), `unauthorized_client` (`400`: the secret is right but the feed isn't on for this app), `invalid_scope` (`400`: the
  secret is right but `scope` isn't exactly `ship.directory.read`), `temporarily_unavailable` (`429` with `Retry-After`, or `503`).
  One app gets at most 30 tokens a minute; wrong secrets are limited to 30 a minute from one address and 300 in all.
- Every feed call sends `Authorization: Bearer <token>`.
- Errors: `401` (no, bad or expired token; `WWW-Authenticate: Bearer`), `403` (the app isn't allowed the feed, or the token isn't
  for this scope), `404` (provider or feed off), `410` (start again, below), `429` (with `Retry-After`), `503`
  (`group_unresolved` as above, or `temporarily_unavailable`: SHIP can't read the directory completely now). All
  answers are `Cache-Control: no-store` and `application/json`, are never framed, and carry no CORS headers: the feed is for an
  app's server, not a browser.

## What it shows

### People

`{ "type": "user", "id", "username", "displayName", "email", "enabled", "locked", "lockedUntil"?, "kind"?, "changedAt" }`

| Field | Meaning |
|---|---|
| `id` | The account's `objectGUID`, the same value as the sign-in's `sub` |
| `username` | `sAMAccountName`, as the `preferred_username` claim |
| `displayName` | The account's display name, or null |
| `email` | `mail`, or null. Not verified (the sign-in's `email_verified` rule applies) |
| `enabled` | The account isn't disabled. An account that has only expired is still `enabled` |
| `locked` | Locked out now. It turns `false` by itself when a lockout times out: SHIP reads the domain controller's computed lockout flag, so the next `changes` after the lockout duration has passed has the person as unlocked |
| `lockedUntil` | Reserved: when the lockout ends by itself (RFC 3339 UTC). **Not sent yet.** When it is, it's optional and absent for "until an admin unlocks it" and when unknown |
| `kind` | Revision 1.1: `service` or `system` for an account that isn't a person; **left out for a person**, so missing means person. An app treats a value it doesn't know as not a person. Display only (see [Kind](#kind)) |
| `changedAt` | When SHIP last saw the entry change (RFC 3339 UTC), for display. Ordering is by the cursor |

Never in the feed: passwords or hashes, security answers, authenticator or recovery details, phone numbers, addresses, photos,
the groups a person is in beyond the groups below, or any attribute beyond this table.

**Who's in it:** the members of the app's `AllowedGroups` (nested membership counting), or, when the app is open to everyone,
every person account in the domain (user objects; never computers or managed service accounts). Either way:

- **Disabled people stay in the feed**, with `"enabled": false`. Disabling someone is never a removal.
- **"Everyone" includes service accounts** that are ordinary user accounts, with a `kind` (below).
- **Never in it:** the built-in `Administrator` and `Guest` (known by `objectSid`: the domain's SID with RID 500 or 501, whatever
  they're called, in Active Directory and Samba alike), `krbtgt`, and the app accounts "Connect an app" makes (the SHIP Apps OU and SHIP App Readers group). Those are
  an app's way to read the directory over LDAP, not people, and SHIP signs none of these in.

A person who stops qualifying (removed from the allowed groups) is sent as a removal, like a deletion, with
`"reason": "out-of-scope"`.

### Kind

So an app can tuck system and service accounts away in its lists without a filter of its own. SHIP decides it for each account,
first match wins:

1. `system`: `isCriticalSystemObject` is TRUE, a `krbtgt_` name (read-only DCs' accounts), or the domain's RID 500 to 504
   (Administrator, Guest, krbtgt, DefaultAccount, WDAGUtilityAccount) for directories that don't set the attribute.
2. `service`: the account SHIP signs in to SMTP with (the broker's `Mail:Username`). A `name@domain` login matches an
   account's whole `mail` or UPN, never a same-named account; `DOMAIN\name` or a bare name matches `sAMAccountName`. The From
   address is not a rule (a no-reply From is caught by rule 4, and an admin sending as their own address stays a person).
3. An admin's choice on the user's page in SHIP (Shown to other apps as: **Not a person** gives `service`, **This is a person**
   gives a person). Each choice is audited like any admin change (events 7001 and 7002, with the admin and the account), needs a
   fresh sign-in for a protected account, and is kept in `person-kinds.json` in the broker's data folder. The switch shows only
   when the broker has a feed (not in direct LDAP mode); a damaged file is refused with a clear message and left as it is. It can't make a rule 1
   or 2 account a person, except the built-in Administrator (RID 500), which "This is a person" may override. If both
   choices are somehow recorded, "This is a person" wins.
4. `service`: Entra Connect's connector account (`MSOL_` or `AAD_` and 12 hexadecimal digits, or the description Entra Connect
   writes), an account with a `servicePrincipalName`, or a no-reply name (`noreply`, `no-reply`, `donotreply`, `do-not-reply`,
   `postmaster`, `mailer-daemon`) as the account name or the part of its mail address before the `@`.
5. Otherwise a person. An account with no first or last name is deliberately not a rule: real people often have only a display
   name.

A kind change (a new rule match, an admin's choice, the mail account changing, an upgrade with new rules) goes out only as
ordinary upserts of the users whose kind changed. It never ends cursors or asks for a resync.

What an app must do with it (the contract's MUSTs): kind **never** changes access, sign-in, sync or the group filter; an account
with any access level, or any Admin or Co-Admin, is never hidden, only labelled; where non-persons are hidden, the list says how
many with a one-click Show; a kind change on an account with access is shown to the app's admins; an app never starts a full
resync because an account's kind changed, and applies the change as the upsert it is; and any list that previews or confirms
a change of access (who becomes Admin, who joins when following starts, who loses access) shows every account it affects,
whatever its kind, with no hidden count and no Show button standing in for them.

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
- A nested group that is no longer under any listed group (taken out of its parent) is sent as a removal with
  `"reason": "out-of-scope"`. **A group the admin takes out of the filter is not:** changing the app's settings ends every cursor
  (`410`, `"reason": "filter_changed"`), and the new snapshot simply doesn't have it.

### Removals

`{ "type": "user" | "group", "id", "deleted": true, "reason"?: "deleted" | "out-of-scope" }`

A deleted object is sent as a removal for as long as the cursor stays valid (below), so an app that was offline for a while
still hears about it. The app removes everything it keeps under that `id` and ends the person's sessions.

## Reading it

All calls are `GET` under `/api/directory/v1` and answer `200` with JSON.

| Path | Purpose |
|---|---|
| `/snapshot?page=&limit=` | **Full resync.** Every person and group in scope, in pages. `limit` is 1 to 500 (default 200). Each answer is `{ "items": [...], "next": "<page token>" or null, "cursor": "<cursor>", "totals": { "people": n, "groups": n } }`. `totals` counts what the app sees as of that page's answer (hidden groups included); if something changed while paging it may differ from what was paged, and `changes` brings that up to date. `page` is the `next` of the call before. `cursor` is the same on every page of one snapshot: SHIP takes it **before** reading the first page, so changes made while the app pages are in the first `changes` read. Items are idempotent upserts by `id`. After the last page (`next` is null) the app deletes anything it holds that the snapshot didn't send, then starts `changes` from `cursor` |
| `/changes?cursor=&limit=` | **What changed since `cursor`:** items in the same shapes, removals included. The answer is `{ "items": [...], "cursor": "<new cursor>", "more": true or false }`. While `more` is true the app calls again at once with the new cursor. When it's false the app waits (it may poll every 15 to 30 seconds) and calls again with the new cursor. Reusing a cursor is safe: the same cursor gives the same items again, and an app that processes items twice ends in the same state |

- **The cursor is opaque.** An app stores it as it is and never builds, reads or compares one. `changes` without a `cursor` is
  `400`: the start is always a snapshot.
- **Full resync needed.** A cursor or page token SHIP can't go on from gets **`410 Gone`** with
  `{ "error": "resync_required", "reason": … }`. The app then runs `snapshot` and carries on from its cursor. It never guesses.
  `reason` is `filter_changed` (an admin changed who may sign in to the app, or its group filter; also every cursor made by a
  SHIP from before app accounts, `Administrator` and `Guest` were left out, so that an app that was sent them drops them) or `cursor_expired` (anything
  else: older than the 24 hours of changes SHIP keeps, from before the SHIP broker restarted, as it keeps its comparison in
  memory, or not one SHIP made). A page token has no timer of its own: it expires when its snapshot's cursor would, or on one of
  those changes.
- **Order.** Within a call a group may come before the people it names, or the other way round. An app resolves `id`
  references after the call, not during it. A change to someone's enabled or locked state is always its own item, so an app can
  end sessions as soon as it reads `enabled: false` or `locked: true`.
- **Quickly.** SHIP reads the directory when asked (no cache older than 10 seconds, and none older than the last change SHIP
  itself committed, so the first call after a save in SHIP reads again; an app can't skip the cache any other way), so a disable or lockout shows in the next
  `changes` call after it reached the domain controller SHIP reads. An app that must react within a minute polls every 15 to
  30 seconds. **One app may make 120 feed reads a minute** (snapshot pages and `changes` calls together; 1,200 for all apps),
  then `429` with `Retry-After: 60`.
- **Size.** The feed reads at most **20,000 person accounts** (every one in the domain, whether the app sees them or not), 5,000
  groups and 5,000 direct members in a group. A directory past any of them gets `503`, never a shortened list.
- **Cost to the domain controller.** SHIP reads the directory at most once every 10 seconds for each app, plus once after a
  change SHIP made; a call within that
  answers from memory with no LDAP query. A read is one paged search for people (one query per 500), one for groups (one per 500,
  plus one for each further 1,500 members of a large group) and, when app accounts are set up, two single-object lookups. A small
  domain is about four queries a read, whether or not anything changed.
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
version: direct LDAP mode answers `404`, and the Linux broker, which has no reader for the feed yet, answers `503`.
