# SHIP to-do

The running plan: what's done, what's in flight, and what's next. Goal: replace PWM and LAM, cover the vast majority of
what admins do in Active Directory Users and Computers (ADUC) and the AD Administrative Center (ADAC), and go beyond
both. Items are checked off as they land on `main`. Effort: S small, M medium, L large, XL very large.

Legend: **[x]** done (merged) · **[~]** built, in review or not merged yet · **[ ]** to do

## Foundations

- [x] Broker channel: pinned mutual TLS, pairing with a one-time setup code, replay guard, port isolation (#2)
- [x] Sign-in with an AD password through the broker, session tickets, My profile (#4)
- [x] Change password with the domain's live rules (#6)
- [x] Broker foundation: one class per operation, shared checks, policy.json (#11)
- [x] Repo setup: PR-only main, Copilot review, owner approval, Dependabot, secret scanning, Docker Hub publishing
- [x] Release tag ruleset (v* admins only) and immutable releases
- [x] Process: local review loop (review, fix, repeat until clean) before every push

## Wave 1 (PR #18)

- [~] Self-registration into a configured OU, generated first.last names, approval option, hourly limits
- [~] Forgotten password by emailed code (broker sends mail; admins excluded unless a recovery profile allows it)
- [~] Profile editing: recovery email, mobile phone, photo
- [~] Directory admin console, users: search, details, reset password, unlock, enable/disable
- [~] One consistent UI, signed-out landing on sign-in, strict fail-closed policy.json reader

## Wave 2

- [~] Settings area generated from policy, live reload, audit, branding, unpair; SMTP password bound to its server
- [~] Security questions (reads PWM's pwmResponseSet) and recovery profiles, admins included when configured
- [~] People search with org chart and photos, run as the signed-in user
- [~] Sign in with Microsoft Entra ID, validated by the broker, SID mapping
- [~] Signed releases and a one-paste broker installer, upgrade and uninstall

## Wave 3 (building)

- [~] Directory admin: Groups, Computers and OUs, with a tree navigator (A3), full group membership (A11), computer
      details (A25)
- [~] **All-attributes view and editor** for any object (A1): every attribute the class allows, set or not; editors by
      syntax (multi-valued, integers, large integers, booleans, timestamps as dates, DN pickers, binary as hex, SIDs and
      GUIDs decoded, userAccountControl/groupType/encryption types decoded); "writable only" filter from
      allowedAttributesEffective; never unicodePwd or krbtgt; recent sign-in for SPNs, delegation, sIDHistory, adminCount
- [~] Authenticator app (TOTP) for sign-in and as a recovery method (optionally pwmOtpSecret)
- [~] Import from PWM: question pool, recovery methods, registration OU, profile fields, email checks, authenticator
      settings, mail, branding from PwmConfiguration.xml (preview, then saved through Settings; `import-pwm --dry-run` on
      the broker)
- [~] Verify a new recovery email with a code before saving it, in My profile and registration; notice to the old address
      (phone numbers wait for a text-message channel, B18)
- [~] Direct LDAP mode (service account from a Docker secret; AD, Samba, OpenLDAP) as an alternative to the broker; the
      console manages users only there, and authenticators live in SHIP's own files (groups, computers, OUs and the
      attribute editor without S4U are a follow-up)
- [~] "Install the broker for me" over WinRM from the setup page (HTTPS first with certificate confirmation, HTTP with
      message encryption only when allowed; NTLM from .NET itself, no Kerberos libraries in the container)
- [x] Dock status reads (Dock 1.2 §8.4): `GET /api/dock/v1/status` for paired hosts granted `status`; self for anyone,
      others for admins and the helpdesk (within its rules) where the host may show the console; one batch LDAP search
      as the person (S4U)

## Next up (wave 4 candidates, best value first)

ADUC replacement:
- [~] A5 Copy user (S) · A6 Rename (S) · A7 Move, single and bulk (S) · A8 Safe delete with type-to-confirm (M)
- [~] A4 Object creation templates and wizards for users, groups, OUs, contacts, computers (M): New menus, wizards with
      ADUC-style names and live uniqueness checks, AdminTemplates in Settings (computer "who may join" is a follow-up)
- [~] A17 Account tab parity: expiry, logon hours, workstations, cannot-change-password ACE, smart card, sensitive (M)
- [~] A20 Organization tab: manager picker, direct reports (S) · A19 Reset dialog extras (S)
- [~] A26 Windows LAPS password viewer with audited reveals (M) · A27 BitLocker recovery keys (S-M): LAPS and BitLocker tabs on
      computer pages, Find a BitLocker recovery key, Expire now; read as the admin, encrypted LAPS decrypted on the DC as the admin
- [~] A32 Saved queries plus a built-in pack (locked, disabled, expiring, stale, Kerberoastable...) (M)
- [~] A34 Bulk actions with dry-run preview (M), including expiring LAPS passwords (A26's Expire now)
- [x] A35 CSV/LDIF import and export (M): Export… on the Users, Groups and Computers lists and query results (CSV, formula-safe
      with a byte order mark, or LDIF; secrets and hidden attributes never), and an Import page that creates users (the New
      user wizard's rules and templates, generated passwords shown once) or changes users, groups, computers and contacts
      (allow-listed attributes, groups to join and leave) after a preview, applied a few rows at a time as the admin, with a
      results CSV (LDIF import is a follow-up)
- [~] A36 AD Recycle Bin browse and restore (M): a Deleted page in the console that explains how to turn the Recycle Bin on
      when it's off, lists deleted objects with where they were, and restores them (OUs deleted too first, or elsewhere,
      with a new name), as the admin
- [~] A28 Accurate last sign-in across DCs (S-M) · A29 Lockout source finder (M): a user's Overview asks every DC for
      lastLogon, badPwdCount, badPasswordTime and lockoutTime, and searches the PDC emulator's Security log (or every DC's)
      for 4740, 4771, 4776 and 4625 to show where failed sign-ins and lockouts come from, for admins in Event Log Readers
- [~] A37 Fine-grained password policies, and the change-password checklist using the user's resultant PSO (M): Password
      policies page (the domain's settings and every PSO decoded), create, edit (reviewed, swapping exact values with a
      recheck on conflict), delete, apply to users and global security groups, the resultant PSO on user pages and in the
      change-password checklist
- [~] A39 Per-attribute change history from replication metadata (M), with C25's audit viewer: a History tab on every object page
      (attribute changes, linked values added and removed, the object's SHIP activity) and an Activity page with filters and CSV
- [~] A42 Delegation of Control wizard (the enabler for helpdesk roles without new broker rights) (M): common tasks and custom
      permissions on OUs, exact preview, apply as the admin with a recheck on concurrent changes, taking delegations back; with A40
      basics (a Permissions tab decoding owner and DACL, risky entries highlighted) and A41 basics (an effective access estimate);
      a Helpdesk preset granting exactly what SHIP's helpdesk does, as its settings are

PWM parity:
- [~] B1 Helpdesk module and B2 caller verification (M + M): a helpdesk group helps users in chosen OUs (search, a limited
      card, reset password, unlock, clear questions, reset authenticator) as itself (S4U), after checking the caller by an
      emailed code, their authenticator app or their security questions; set-password links (manager approval is a later method);
      the user gets a security notice naming the helpdesk user, and new passwords follow the user's own fine-grained policy
- [ ] B7 Forced enrollment and profile completeness at sign-in (S-M)
- [~] B10 Extra password rules beyond AD's: minimum length, names with look-alikes, banned words, seasons with years,
      repeated or consecutive characters, minimum strength; warn or enforce on admin resets (M)
- [ ] B19 Recovery method matrix and unlock-only path (M)
- [~] B13 Password expiry reminder emails (M): daily and from Settings, per OU and group, once per threshold per password,
      fine-grained policies counted, preview in Settings, editable templates (account expiry reminders are a follow-up)
- [ ] B23 Eligibility explainer: which profiles apply to a user and why (S-M)
- [~] B21 Enrollment and usage reports (M): a Reports page with enrollment (recovery email, authenticator, questions, push
      channel, per OU or group), usage per day from SHIP's activity log, passwords expiring in 14 days and stale accounts,
      each with a formula-safe CSV download
- [x] B22 Audit forwarding (M): the broker (and direct LDAP mode) sends its audit events to a syslog server as RFC 5424 over
      TLS, TCP or UDP (`AuditForwarding`: CA or key pin, minimum severity, event ID list), with event ID, actor, targets,
      outcome and client address as structured data and never a secret; a bounded queue drops the oldest (counted, 8302);
      Send test event in Settings; events 8300 to 8306 (CEF/GELF, email alerts and hash chaining are follow-ups)
- [~] B4 Forgotten username (S): "Forgot your username?" on sign-in emails the username to the recovery email when exactly
      one account that may use email-code recovery has it; always the same answer and timing, recovery's limits
- [~] B17 Email templates with preview (M): Settings, Emails changes the subject and text of every email SHIP sends
      (placeholders from a fixed list per email, required ones such as {Code}), live preview, send a test to yourself,
      reset to default; SHIP keeps its layout and encodes the values (SMS has no channel yet)
- [~] B18 More code channels (M): ntfy, Gotify, Pushover, Telegram and Signal under Settings, Push channels (tokens
      write-only and tied to their server); users confirm a destination with a code in My profile; "Code by push
      notification" in recovery profiles with the same answers and timing as email codes; security notices go there too;
      outbound only to the servers set, never loopback or link-local (SMS is a follow-up)

Beyond:
- [~] C2 Breached-password check (HIBP k-anonymity, offline corpus option) (S-M) · C3 Strength meter (S)
- [~] C14 Helpdesk roles, basics: the Helpdesk section in Settings (groups, scope OUs, allowed actions, checks per action)
- [x] B9 App tiles on Home (S) and C50 "apps that use your password" (part): Settings, App tiles lists links to other apps
      (https, or http on the home network when allowed) with a built-in icon, an uploaded PNG/SVG (SVGs rebuilt from an
      allow-list) or the site's own icon fetched once by the portal (SSRF-safe), a category and groups; the broker shows each
      user only their groups' tiles, and a password change lists the apps marked as using the same password (8200 to 8219).
      Still to come for C50: sign-in name hints and "Request access" (needs C15/C16)
- [ ] C1 Passkeys for sign-in, recovery and step-up (L)
- [~] C6 Security notifications (new sign-in, password/recovery changes, admin actions on your account) (S-M): sent in the
      background with the IP address, a switch for each in Settings, a new browser told apart with a cookie
- [~] C21 Stale account cleanup (M): a Stale accounts page (no sign-in for N days, never signed in after a grace period,
      expired; the exact last sign-in from every DC where cheap) acting through the bulk actions (disable, move, add a note, delete
      only with the AD Recycle Bin on); Settings, Stale account cleanup with exclusions and an optional schedule that only reports
      by default (report plus an emailed link), or disables or moves within listed OUs after warning people first, never deletes
- [x] C47 Kid accounts (H): Settings, Family accounts (kids' OUs, the parent link through manager or secretary, a template,
      a username scheme, a kids' fine-grained password policy the Family page offers to create); the console's Family page (New
      kid, parents, pause); My family for parents (`ParentsCanManage`): last sign-in, a new password with a passphrase
      suggestion, pause and unpause, all as the parent (S4U) through Delegate control's Family preset, only for kids that name
      them inside the kids' OUs and never protected, admin or helpdesk accounts (7660 to 7666)
- [x] C48 Schedule-based access (M): named schedules (School nights, Weekends) or custom hours written to logonHours in the
      family's time zone and rewritten when the week or daylight saving time changes them, more time from parents taken back
      automatically as the person who granted it, and optional bedtime that disables and enables kids with the broker's
      rights only inside the kids' OUs (`Family:Bedtime`, off by default; 7665 to 7673)
- [ ] C12 Security posture dashboard, PingCastle-lite (M)
- [ ] C15 Self-service groups: join/leave open groups, owners manage members (M)
- [ ] C20 Joiner/mover/leaver wizards (M)
- [ ] C24 Reports pack with scheduled email (M)
- [ ] C41 Health dashboard: broker, clock skew, certificate expiry, mail, policy errors (M)
- [x] C30 Prometheus metrics (S): `/metrics`, off by default and only with a bearer token (Docker secret or
      `Ship__Metrics__TokenFile`) or direct requests from `Ship__Metrics__AllowedNetworks`; sign-ins, recoveries,
      registrations, bot check, broker connected and round trip, sessions, mail and push sends, audit forwarding; fixed
      labels only; a Grafana dashboard in docs (OpenTelemetry tracing is a follow-up)
- [x] C34 Command palette (M): Ctrl+K (Cmd+K) or the app bar's search button; pages, Settings sections, users, groups and
      computers through the admin search (as the admin), and quick actions (reset password for X, unlock X) that open the
      user's own dialogs. Admins only for console targets; everyone else gets My profile, Change password, People
      (and the helpdesk for its members). A combobox with a listbox, arrow keys, Enter, Escape and focus kept inside
- [x] C35 Pinned objects (S): pin users, groups, computers, OUs and queries from their page; they show under "Pinned" in the
      console's menu (each with its own Unpin button, so a pin whose target is gone can still go) and in the palette. Per
      admin in `/config/pins` by a hash of the SID, at most 30 each (9100, 9101)
- [x] C36 Installable app (M): web app manifest with the ship logo (192, 512 and maskable), theme colors from the theme
      cookie, a service worker that only caches the static shell (never pages, `/_blazor`, `/api`), an offline page, a
      new version taking over on the next load, and "Install SHIP" in the account menu and the wide app bar where the
      browser offers it
      (`worker-src 'self'`, `manifest-src 'self'`). Still to come for C36: mobile admin cards and Web Push for approvals
## First beta

- [~] Admins may change their own account in the Account, Organization and All attributes tabs (`Admin:AllowSelfChanges`,
      off by default), with a recent sign-in, event 7602 and lockout guards that are always on (never disable yourself,
      leave the admin group or take "must change" with "cannot change"; confirm expiry, logon hours, "Log on to", smart card)
- [~] The console, the helpdesk and Settings only from listed networks (`Admin:AllowedNetworks`): the portal sends the browser's address
      (trusted proxies only) and shows "only available from your network"; the broker refuses outside (7600) and Settings
      won't save a list that leaves out the saving admin (7601)
- [~] Extra host names (`Ship__Hosting__PublicUrl`, `Ship__Hosting__HostRedirects__<host>`): each redirects to its configured
      path on the canonical address, X-Forwarded-Host only from trusted proxies, settings checked at startup
- [~] B24 Where you're signed in: My profile lists your SHIP sessions (browser, address, how and when) with sign out for
      each and everywhere else; ending takes effect in open pages at once; password changes and resets (self, Forgot
      password, admin) end the other sessions; admins see a user's sessions and sign them out (broker-checked, 5200)
- [~] C10 "Wasn't me" link in security emails (`SecureAccount`): broker-made, single-use, 7 days by default, signs the account
      out everywhere and asks for a password change (5201, Critical); same answer for every link that can't be used
- [~] One change at a time: every directory-changing broker operation (admin console, helpdesk, bulk, registration, Settings save and
      reset, users' own profile, security questions, authenticator and recovery reset) runs under one broker-wide lock
      (`DirectoryWriteLock`, 30 s wait bounded by what's left of the request, then "busy"); reads, sign-in and changing a
      password with the current one never wait
- [~] B16 Bot check without a CAPTCHA service (`ProofOfWork`): the browser solves a SHA-256 proof of work in a Web Worker
      before registration and forgotten passwords, and sign-in (and the signed-out password change) after recent failures; signed, address-bound, single-use
      challenges, difficulty that adapts to load and failures, events 1400 to 1405
- [~] C46 household setup wizard (part): after pairing, /setup/wizard signs in and walks through the admin group
      (`setup.claim-admin`: no Admin:Group yet, domain administrator by S4U token, member of the group; 3400 to 3403), PWM
      import, sign-in and authenticator, admin networks, recovery, registration and mail, with progress read from policy.json
      and a "Finish setting up SHIP" card on Home. Setup needs no code from the home network (`Ship__Setup__RequireCode`,
      3410), offers Install it for me first, and finds the domain controller by DNS SRV and a /24 scan (3411, 3412).
      Still to come: the other C46 household extras (kid accounts are C47)
- [~] S3 Sessions survive broker restarts and upgrades: the ticket key is kept in `ticket-key.bin` (DPAPI, SYSTEM and
      Administrators only; direct LDAP: the portal's key folder) with a current and a previous key,
      `ship-broker sessions rotate-key` (twice signs everyone out), `Sessions:PersistentKey=false` for memory only, a damaged
      file set aside as `.bad-<time>`, events 5230 to 5234. The upgrade that brings it signs everyone out once. Forgot
      password reset tokens and registration email proofs survive a restart too, still once each: their used lists are kept
      in `reset-tokens-used.bin` and `registration-proofs-used.bin` (hashes and expiry only, fail closed, 5235 to 5240; #348)
- [~] S2 Ticket v2 (`t2.`): records `amr` (`pwd`, `otp`, `mfa`), the objectGUID and when a second factor was proven, and the
      portal keeps them as session claims for step-up and the OIDC provider (still to build); `t1.` is no longer read
- [x] S4 OpenID Connect provider, signing key (part 1 of a stack): the broker makes an RSA-3072 key in the DC's machine key
      store (non-exportable, `oidc-keys.json` says which is current), publishes it with `kid` = RFC 7638 thumbprint
      (`oidc.keys`), and rotates it in two steps (`oidc.keys.prepare`, `oidc.keys.switch` after `KeyAnnouncePeriod`, the old
      key kept for `RetiredKeyPeriod`). Off until `OidcClients:Issuer` is set; refused in direct LDAP mode; events 8400 to
      8407 and 8414. On the portal: `/.well-known/openid-configuration` and `/oidc/jwks` (anonymous, CORS `*`, never
      framed, keys read at most once a minute and the last set served for an hour when the broker is away, 404 unless the
      broker's issuer is exactly `Ship__Hosting__PublicUrl`), and the Signing key
      panel in Settings, Apps (events 8440, 8441). S5 app registry in `OidcClients:Clients` (exact https redirect URIs,
      required `AllowedGroups` or `everyone`, `GroupClaimFilter` with `groups`, one home portal), client secrets made by the
      broker and shown once (only the SHA-256 kept, other hashes refused), events 8410 to 8416. `oidc.idtoken.sign` builds and signs ID tokens itself from the
      broker's ticket and the registry, refusing any portal-supplied claim or header (8420 to 8422). S6: `/oidc/authorize`
      (PKCE S256, `prompt=none` following the sign-in profile's renewal rules, `iss` in the response) and `/oidc/token`
      (client secret checked on the broker in constant time, single-use 60 s codes, 5 min access tokens in portal memory),
      event 8423. S7: `/oidc/userinfo` (only with the broker's own 7 minute proof for that person, app and scopes), the
      profile picture, `/oidc/logout`, and the profile, email and group claims in ID tokens and userinfo (8425 to 8428).
      Still to come: back-channel logout (S8), and `OidcClients` in #343's never-framed Settings list
- [~] Web hardening (#335): no GET changes anything. Starting Sign in with Microsoft and "I've saved them" after new
      recovery codes are form posts with antiforgery (loading the codes page only looks, so a framed load can't use them
      up), and the Entra certificate is made only by Settings' Create certificate. Over https the session, second-step,
      Microsoft flow and antiforgery cookies are `__Host-` cookies, so sibling hosts can't toss them (one sign-out on upgrade).
      Admin downloads (CSV and LDIF exports, the cleanup report) are form posts with antiforgery, and the BitLocker key ID
      search runs on Find, not from the address (#344). Pages that record a "looked at" event (Activity, stale accounts,
      Reports, a cleanup report, a helpdesk card, a person's card) load only once the page is open in a browser (#356)
- [~] Dock 1.4: `manage` links and the `admin.group` surface. `manage.apps/connect` once `/admin/apps/connect` exists
- [x] Dock 1.1 surfaces for SHIP 1.3: the manifest lists `surfaces` (`admin.user` takes `user` subjects), and pairing
      approves each surface per host (`Dock:Hosts[].Surfaces`, `admin.user` only with the console) and returns
      `surfaces=`; the three surface pages (`/dock/surface/...`) with their own handshake, `dock:resize`, `dock:open` and
      `dock:context`, built from My profile's cards and the user page's actions. Account and password pages start unticked
      for distinct DNS names without a Public Suffix List; an admin can still opt in (#364)
- [x] Docked full app (Dock 1.3): per host "Everything works inside" (`Dock:Hosts[].FullApp`, opt-in; pairings an admin
      made with the console and account pages turned on once by the broker, event 8010). Every page and action works in
      such a host's frame, dangerous changes ask a code or password first, admins see a per-host security phrase there, and no
      token or secret reaches the host's address bar. Needs the portal and the DC broker updated; live test below
- [x] "Always open SHIP inside <portal>" (`Dock:Hosts[].OpenInside` and `Tab`, off by default): top-level loads of app
      pages go to the portal's SHIP tab (Settings and every other page too where everything works there);
      `?standalone=1` is the way out
- [ ] Dock 1.3: prefill SHIP's tab from `dock:welcome`'s `host.tab` / `host.tabPath`. A hint only, shown to an admin to
      confirm; it never turns the redirect on or changes it by itself

## Known issues (from review)

The ones found in the PR #21 reviews are tracked as GitHub issues (label known-issue). Below are beta-prep's own,
non-blockers under the beta triage rule, not filed yet:

- Changes made outside SHIP (ADUC, scripts, another broker) aren't ordered with SHIP's; checks see them only if they land
  before the check runs (a tree delete re-reads what's inside just before it, the rest don't).
- The lock is per broker process: two brokers serving one domain don't share it.
- A long bulk apply or tree delete holds the lock; other changes wait up to 30 s (or half the request's lifetime), then are
  refused as busy. A change that gets the lock can still outlast the portal's wait if it runs long itself.
- Writes waiting for the lock each hold one of the broker channel's 16 request slots, which sign-in and recovery share
  (needs about 16 queued writes within 30 s to matter; users' own changes count, a recovery reset only once its token
  checks out).
- Registration's and recovery resets' password checks (including the breached-password lookup, up to 5 s) run under the
  lock.
- With the admin's own objectSid unreadable, the portal can't open their user page (ActiveDirectory.cs ToAccount
  throws). Use the SID already resolved for the session when the objectGUID matches.
- Reconfiguring direct LDAP disposes the old provider, lock included, while a write may still hold it; that write then
  reports a failure although its change was made (registration's own lock had the same issue).
- With direct LDAP to a directory that hides objectGUID/entryUUID from the service account, the admin's own account is
  only known by SID, so self changes allowed by `Admin:AllowSelfChanges` are refused when they also can't read their
  objectSid (the guards still apply).
- Bot check: the per-username failure count keys on the name as typed (`DOMAIN\` and `@suffix` removed), so an account
  whose UPN prefix differs from its sAMAccountName has two counts; spreading guesses across both doubles the tries before
  the username rule asks for the check (the per-address count and the broker's per-account limit still apply). Count under
  an identifier the broker resolves, without revealing whether the account exists.
- Bot check: anyone can raise everyone's difficulty (up to `MaxDifficulty`) by asking for many challenges from many
  addresses, since the global load adds bits. That's the intended "harder under load", but it lets a flood slow down
  real visitors too (about 15 seconds on a phone at the default ceiling).
- Bot check: a challenge's difficulty is fixed when it's handed out, so one fetched before a burst of failures stays as
  easy as it was for its 10 minutes (each fetch still counts toward that address's difficulty).

Setup wizard, setup code and DC discovery (feature/setup-wizard reviews), non-blockers:

- A proxy that adds none of the headers SHIP looks for makes every visitor look like the home network (documented in
  broker.md; set Ship__Setup__RequireCode=Always).
- SettingsService.AdminGroupState waits on its lock synchronously (as Describe does), holding a thread while a save runs.
- A rogue host on the LAN answering LDAP on 389 can show up as a DC card (documented: check the name before entering a
  domain admin's password).
- The DNS SRV client doesn't check that the UDP reply came from the server it asked (only the query id).

From the sessions and "Wasn't me" review (feature/sessions), non-blockers:

- Password changes made outside SHIP (ADUC, Windows) don't end SHIP sessions until the broker refuses their tickets.
- The session list is written whole on every sign-in and sign-out (up to 2,000 sessions, about 1 MB); fine for a home
  or small office, worth batching for bigger sites.
- "Wasn't me" links use `Notifications:PortalAddress`, so a `Notifications` section that can't be used also leaves the
  link out of the older notices (admin reset, Forgot password reset, recovery email changed); the emails still go out.

## Backlog

ADUC replacement: A2 Advanced Features view · A9 protect from accidental deletion · A10 object picker · A12 group
properties and conversion · A13 contacts · A14 remaining ADUC tabs (dial-in, certificates; telephones and address are in the Organization tab) · A15
PowerShell equivalent of each action · A16 deep links by GUID · A18 profile tab (paths; no folder creation) · A21 mail
attributes without Exchange (proxyAddresses, uniqueness check) · A22 service accounts and gMSA · A23 SPN editor with
duplicate check · A24 delegation view · A30 offline
domain join helper · A31 Find dialog parity · A33 column chooser and saved views · A38
domain policy view · A40 ACL viewer (beyond the Permissions tab: inherited from, editing any entry) · A41 effective
permissions (beyond the estimate: privileges, claims) · A43 replication status · A44 sites, subnets, roles · A45 GPO
links · A46 DNS zones · A47 printers and shares · A48 UPN suffixes and trusts · A49 schema browser · A50 multi-domain ·
A51 authentication policies and silos.

PWM parity: B3 account information page · B5 account activation · B6 guest/sponsor accounts ·
B8 self-delete for registered accounts · B11 passphrase generator · B12 password entry
details · B14 active on all DCs check · B15 intruder dashboard · B17 SMS templates (email is done) · B18 SMS codes (push channels are done) · B20 helpdesk-only
questions ·
B25 generic OIDC sign-in · B26 registration extras · B27 read-only REST API · B28 config editor niceties.

Beyond: C4 fuzzy banned terms · C5 existing-hash audit (admin CLI only, never in the broker) · C7 step-up rules · C8
risk signals · C9 security info page · C11 canary accounts · C13 break-glass controls · C14
helpdesk roles UI · C16 approval workflows · C17 just-in-time elevation · C18 scheduled actions · C19 manager-approved
recovery · C22 before-change snapshots · C23 inline diff and undo · C25 audit viewer and
object timeline ([~] with A39) · C26 People search extras · C27 webhooks and push notifications · C28 Entra Connect awareness · C29
dashboard widgets · C31 SCIM · C32 SSO companion mode · C33 Windows sign-in screen link · C37 accessibility (WCAG 2.2 AA) · C38 localization ·
C39 built-in help · C40 multiple brokers and HA · C42 configuration bundle · C43 signed broker update pull · C44
two-person rule for risky settings · C45 Samba AD in CI · C46 household setup wizard · C49 Wi-Fi/NPS helper.

Full descriptions, value/effort and least-privilege notes for every item: [docs/ideas.md](docs/ideas.md).

## Live tests owed on the DC

- [ ] Dock status reads: the batch search behind `GET /api/dock/v1/status`, as the person (S4U)
- [ ] Docked full app in HomePort: after upgrading the broker, event 8010 and "on" in Settings, Docking; every section,
      BitLocker search, LAPS reveal, delete and bulk in the frame with the code prompt and security phrase; CSV download and
      copy buttons; HomePort's address bar never shows a `t=`, `code=` or `returnUrl=`
- [ ] Stale accounts: lastLogon read from every DC for users (computers stay approximate with more than one DC), the
      in-chain exclusion filter, bulk Delete with the Recycle Bin on; a scheduled Disable/Move run as LocalSystem (the exact
      userAccountControl swap, ModifyDN into MoveTo), cleanup.json owned like policy.json, the warning and report emails
- [ ] Family accounts: the Family preset applied to a parents' group on a kids' OU, then as a parent (S4U): a kid's password
      (with the kids' PSO applied, a passphrase without complexity), pausing and unpausing (the userAccountControl swap as the
      parent), more time written to logonHours and taken back by the scheduler as the parent; a parent without the preset
      (Access denied, 7661); ADUC's Logon Hours showing a schedule in the DC's time zone, and the rewrite the week daylight
      saving time changes (7665); bedtime as LocalSystem (7668, 7669), family.json owned like policy.json; New kid from the
      Kid template and manager written as the admin; events 7660 to 7673

- [ ] Registration create/password/enable/delete, name collisions with other UPN suffixes
- [ ] Recovery reset with password history, unlock, notice mail; questions from pwmResponseSet; ship1 write
- [ ] Forgotten username: the otherMailbox search (case, several values, a shared address, more than 10 matches), the
      reminder mail in Outlook/Gmail; a custom email wording (Settings, Emails) and Send me a test through the real SMTP server
- [ ] Profile writes as the user (S4U) with broker fallback; photo upload
- [ ] Admin console: reset rejections (0000052D), must-change on a never-expires account, atomic enable/disable
- [ ] Settings: policy.json write keeps its ACL, file watcher, pickers, SMTP password file with endpoint binding
- [ ] People search as the user; Entra sign-in end to end with the real tenant (the form post's page going on to
      Microsoft, from a framed sign-in's popup too, and `__Host-` cookies behind the proxy)
- [ ] Docked in HomePort: SHIP's buttons, links and focus rings take HomePort's accent in light and dark mode; with
      HomePort's "which account" choice on, signed in to HomePort and SHIP as different people shows Switch account
- [ ] One-paste installer, upgrade, uninstall from a real release
- [ ] Install it for me: HTTPS listener with an enterprise CA certificate, with a self-signed one (confirm the thumbprint),
      HTTP with encryption, a wrong password, NTLM blocked; from the Linux container (managed NTLM)
- [ ] uPNSuffixes read from CN=Partitions; UPN-wins tie-break
- [ ] Admin objects: tree and contents as a delegated admin, ranged member/memberOf (5,000+), add/remove members with
      permissive modify, computer enable/disable swap, protected-from-deletion read, schema read and allowedAttributes /
      allowedAttributesEffective as the admin, extended DN links, attribute edits (strings, flags, FILETIME, DN by GUID)
- [ ] Recovery email confirmation: code mail arrives at the new address, otherMailbox written as the user (and with
      BrokerWritableAttributes), old-address notice, registration with a confirmed address
- [ ] PWM import with the real PwmConfiguration.xml: preview, import, then recovery with imported questions and pwmResponseSet answers; `import-pwm --dry-run` on the DC
- [ ] Session ticket key: `ticket-key.bin` created by the service with SYSTEM and Administrators only, sessions surviving a
      service restart and an upgrade, `sessions rotate-key` from an elevated window picked up within 5 seconds (5231),
      twice signing everyone out, no `ticket-key.bin.lock` left behind, the data folder still trusted at the next start;
      a Forgot password code verified, the service restarted, the reset still working once; `reset-tokens-used.bin` and
      `registration-proofs-used.bin` with SYSTEM and Administrators only
- [ ] Authenticator apps: broker write of pwmOtpSecret and admin reset as the admin, allowedAttributesEffective check as the
      user (SELF write on pwmOtpSecret refuses sign-in), DPAPI key and files under ProgramData, PWM-written pwmOtpSecret
      values (JSON with recovery codes) signing in, Entra amr=mfa skip, forced set-up after the deadline
- [ ] Wave 3 together: import the real PwmConfiguration.xml's email checks and OTP settings, then register and change a
      recovery email with a code; pwmOtpSecret listed but never shown in All attributes; direct LDAP authenticator set-up,
      sign-in and an admin reset inside and outside AdminOus, security answers with BrokerFiles in /config/keys; Install it
      for me against a real DC, then direct LDAP refused; a half set up Authenticator section with and without SignIn Off
- [ ] LAPS and BitLocker: Windows LAPS in clear text and encrypted (NCryptUnprotectSecret under S4U as an authorized
      decryptor, then as an admin who isn't one: error 7304 and the Get-LapsADPassword hint), legacy LAPS, an admin without
      read permission (nothing stored), Expire now with and without Set-LapsADResetPasswordPermission and the client rotating
      afterwards, BitLocker keys under a computer as a delegated admin, Find by key ID across the domain (speed of the
      name=*{XXXXXXXX* search on a big domain), a DC refused, events 7300 to 7306
- [ ] Password rules: Have I Been Pwned online from the DC (outbound HTTPS, proxy, timeout), an offline --single file and
      a range folder on the DC, Test the breach check; with rules on, a password change checks the rules inside its one
      bind (a wrong one still counts once toward lockout, an expired one still works, an OpenLDAP grace login is used once); recovery, registration, and an admin
      reset that was warned and then done anyway (event 1303)
- [ ] Account and Organization tabs: userAccountControl swap with a concurrent change, pwdLastSet 0/-1, cannot-change-password
      DACL (deny Everyone and SELF, then allow again; ADUC shows the same), DACL read refused for a delegated admin,
      msDS-SupportedEncryptionTypes, logonHours from a non-UTC browser (check ADUC shows the same hours), accountExpires end of
      day against ADUC, userWorkstations, manager picker and directReports, msDS-ResultantPSO read as a domain admin and as a
      delegated admin, reset notice mail to the recovery email
- [ ] Creating objects as a delegated admin: user add disabled, unicodePwd as the admin with 0000052D, the uac swap and
      pwdLastSet 0, delete on failure; duplicate sAMAccountName/UPN answers (EntryAlreadyExists, 000021C8) racing ADUC; group
      add with member and managedBy; OU deny-delete ACEs on the OU and its parent OU (ADUC and SHIP both show it protected, a
      Domain Admin's delete refuses; what deleting the parent's other children needs afterwards, as a delegated admin);
      pre-staged computer joining; uPNSuffixes in the suffix list; templates resolving OUs and groups as the admin
- [ ] Direct LDAP against a real AD DC, Samba AD and OpenLDAP (with ppolicy and memberOf): LDAPS and StartTLS with a private CA,
      sign-in data codes, change/reset with 0000052D, Password Modify, ppolicy locks, tokenGroups without the Windows
      Authorization Access Group, paging and referrals from the domain root
- [ ] Copy, rename, move and delete as a delegated admin: copy through the New user pipeline (added disabled as the admin,
      then the password with 0000052D removing it again, then the account options swap with pwdLastSet 0), a copy and a New
      user wizard at the same time, UPN-in-use (000021C8) and sAMAccountName clashes on the add, implicit
      UPN clashes, msDS-parentdistname with the extended DN control, modify DN by `<GUID=...>` for rename and move, a move
      refused by "Protect from accidental deletion", clearing that flag (DACL-only write keeps owner and SACL; ADUC's deny
      DeleteChild on the parent stays), tree delete of a small OU and of a computer with BitLocker recovery information, the
      broker's subtree read with the DACL flag, `(objectSid=S-1-5-...)` in a filter, msDS-EnabledFeature for the Recycle Bin
- [ ] AD Recycle Bin: msDS-EnabledFeature on CN=Partitions and msDS-EnabledFeatureBL read as a delegated admin, the
      lifetimes on CN=Directory Service (set, and unset in an old forest), the Deleted Objects search through the WKGUID base
      with Show Deleted plus Show Recycled and the server-side sort on whenChanged (newest first across pages, and what a DC does with more deleted objects than it sorts) as a Domain Admin and as a delegated admin without List Contents (event 7451), the
      extended DN of lastKnownParent for live and deleted parents, a restore (isDeleted removed, distinguishedName replaced) of
      a user that comes back with its groups, password and enabled state, of an OU and then a user in it, into another OU,
      with a new name after EntryAlreadyExists, a duplicate sAMAccountName or UPN, a restore without Reanimate Tombstones
      (event 7452), and a recycled object
- [ ] Notifications: msDS-UserPasswordExpiryTimeComputed read in a paged subtree search under each ReminderOus (with a
      fine-grained policy on some users), tokenGroups for ReminderGroups, reminders.json written in the data folder with its
      owner and surviving a service restart (no second run that day), the daily run at ReminderTime in the DC's time zone,
      Send reminders now and Preview reminders from Settings, retries when the mail server is down; security notices for a
      password change, an admin unlock (single and bulk), an authenticator reset by an admin, a changed mobile phone, and a
      sign-in from a new browser behind the reverse proxy (the IP address is the client's, not the proxy's)
- [ ] Sign-ins and lockouts on a domain with two or more DCs: the DC list from the nTDSDSA objects (an RODC too) and the PDC
      from fSMORoleOwner, lastLogon on each with one DC stopped (5 second timeout, event 7624), the Security log read as the
      admin on the broker's DC with and without Event Log Readers (events 7621 and 7622), another DC's log read with the
      broker's rights (whether DC$ needs Event Log Readers there), the query with an apostrophe in a UPN, a real lockout from
      a phone's mail app (4740's caller computer, 4776's workstation), 4771 from a mapped drive, and MaxEvents on a busy PDC
- [ ] Queries and bulk actions as a delegated admin: the built-in pack on a big domain (paging, lastLogonTimestamp lag,
      msDS-UserPasswordExpiryTimeComputed with a fine-grained policy), a custom query with nested groups (in-chain), CSV in
      Excel, the uac swap with a concurrent change, bulk Expire the LAPS password (with and without
      Set-LapsADResetPasswordPermission, events 7302 and 7361) and a bulk move refused by "Protect from accidental deletion"
      and by AdminLifecycle:MaxBulkMove
- [ ] Password policies: the page as a Domain Admin and as a delegated admin (container unreadable: the note), a PSO
      created, edited and deleted as the admin (S4U), AD's own refusal of inconsistent settings (min age above max age,
      lockout duration below the reset time) matching SHIP's, never/until-unlocked values written as the most negative
      interval, msDS-PSOAppliesTo add/remove for a user and a global security group (and AD refusing a universal group),
      one protected from accidental deletion by ADAC, a concurrent edit in ADAC between read and write, msDS-ResultantPSO
      for the change-password checklist read as the broker (and with direct LDAP's service account on AD and Samba)
- [ ] History and activity: msDS-ReplAttributeMetaData and msDS-ReplValueMetaData as a delegated admin (ranged value metadata on
      a group with 5,000+ members, removed members within the tombstone lifetime, whether pszObjectDn comes back with the
      extended DN's GUID, a value from a deleted object, a removed DC as the originating DSA), password changes showing as one
      row, the Activity page reading the Application log as LocalSystem (XPath on a big log, information events at level 4 or 0,
      long messages split into parts), Actor/ActorSid/Targets lines in real events, CSV in Excel, events 7500 to 7505
- [ ] Permissions and Delegate control: the Permissions tab as a domain admin and as a delegated admin without Read permissions
      (refused), SID names for Builtin and other-domain SIDs, schemaIDGUID / attributeSecurityGUID / CN=Extended-Rights names on a
      real forest (with and without the Windows LAPS and legacy LAPS schemas), each common task compared with what ADUC's wizard
      writes (then a helpdesk account resetting a password, unlocking, joining a computer, reading LAPS and BitLocker keys), the DACL
      written with only the DACL SD flag (owner and SACL unchanged), a concurrent ADUC change between read and write, a
      non-canonical DACL, an OU with a DC moved into it, removing delegations, tokenGroups as a delegated admin, events 7530 to 7536,
      turning inheritance off in ADUC between preview and apply (kept), and whether AD rewrites any entry SHIP writes (event 7536)
- [ ] Helpdesk with the rest of wave 5: the Helpdesk preset applied to a helpdesk group on a user OU, then as a member of it (S4U)
      a search, a code by email, a generated, a typed and a link reset (must change at next sign-in honored, AD's own refusal of a
      weak typed password), an unlock, clearing answers kept in pwmResponseSet and resetting an authenticator kept in an attribute;
      a user with a fine-grained policy (longer minimum length) getting a generated password the DC accepts and the checklist
      showing its rules; each notice arriving naming the helpdesk user; the Activity page and the user's History tab showing
      the helpdesk actions and the notices with Actor and Targets; events 7560 to 7580
- [ ] Your own account with `Admin:AllowSelfChanges` on, as a Domain Admin (adminCount=1) with AllowProtectedAccounts off:
      Account, Organization and All attributes changes go through and log 7602; logon hours or "Log on to" without the DC
      confirmed, then whether SHIP sign-in still works (LogonUser on the DC checks userWorkstations); smart card required
- [ ] `Admin:AllowedNetworks` behind the Synology reverse proxy, with the port published on 127.0.0.1 and
      TrustedProxyNetworks set to the proxy's exact address from event 7603: the address the portal sees (IPv4 and IPv6), the console from the LAN and refused from outside (7600) while My profile works, a Blazor reconnect
      after changing networks
- [ ] Extra host names on the NAS: ad.josh-nas.com and passwordreset.josh-nas.com as reverse proxy rules to the same
      container, redirecting to ship.josh-nas.com; the env names with dots accepted by Container Manager
- [ ] Nested admin routes as the admin: memberOf with extended DNs and the primary group read by SID, removing yourself
      from a group nested in SHIP Admins refused, a second route allowing it; a self reset with must-change while the
      change-password deny is set; ReadCannotChangePasswordAsync for your own account as a delegated admin

## Follow-ups

- [ ] architecture.md says anonymous flows run as a SHIP-SelfService gMSA; broker.md says LocalSystem. Reconcile
- [x] Issue #5: circuit idle test, ranged memberOf on My profile (still to check on a DC: an account in 1,500+ groups)
- [ ] Issue #12: retire PWM (confidential flag on pwm* attributes, remove pwm account and container, rotate noreply)
- [ ] Re-enter the SMTP password on the demo broker after Settings lands (new endpoint binding)
- [ ] Tear down the live demo on WIN25VM01 when Josh is done
- [x] Stop reading `t1.` session tickets in the release after S2 (SessionTicketService.PrefixV1)
- [x] Forgot password reset tokens and registration email proofs still end at a broker restart: their used lists are now
      kept on disk (#348)
- [ ] Offer the Renew-Certificate.ps1 fix (re-apply MailPlus package certificate assignments)
- [ ] Install it for me: find DCs through DNS SRV records; create the KDS root key and the SHIP-SelfService gMSA in the
      same step; offer remote upgrades from the broker update notice
