# Developing SHIP

This guide is for anyone (people or coding agents) adding a feature. Read [architecture.md](architecture.md) first; the
security model there is not optional.

## Layout

| Project | What goes there |
|---|---|
| `src/Ship.Channel` | Wire contracts shared by portal and broker. One file per feature in `Contracts/`, for example `Contracts/Registration.cs`, holding an operations class (`public static class RegistrationOperations { public const string Register = "registration.create"; }`), then the feature's error codes class (`RegistrationErrorCodes`), then the request and response records |
| `src/Ship.Core` | Shared logic with no I/O: naming, password rules, form validation |
| `src/Ship.Broker.Core` | The broker's decisions, one folder per feature (see below). Cross-platform so CI can test it |
| `src/Ship.Broker` | Windows-only. `ActiveDirectory` is a partial class: `ActiveDirectory.cs` holds what every feature shares, and each feature has `ActiveDirectory.<Feature>.cs` implementing its directory interface. `BrokerServices` registers it for every interface |
| `src/Ship.Ldap` | Direct LDAP mode ([ldap.md](ldap.md)): `LdapDirectory` implements every directory interface over plain LDAP (Active Directory, Samba, OpenLDAP) for the portal to run Ship.Broker.Core in process. Cross-platform; the LDAP client sits behind `ILdapConnector`/`ILdapSession` |
| `src/Ship.Portal` | The website. Feature pages in `Components/Pages`, feature-specific broker calls in a small client class that wraps `BrokerClient.CallAsync` |
| `deploy` | `install-broker.ps1`, the broker installer the setup page's one-line command runs (published with each release) |
| `tests/Ship.Tests` | Tests. Broker tests live in `Broker/`, one `<Feature>Tests` class per feature folder; `PortalWithBroker` runs the real portal against the real broker logic |

### Inside `Ship.Broker.Core`

Namespaces follow folders. One type per file, named after the type.

```
Ship.Broker.Core/
  BrokerCoreServiceCollectionExtensions.cs   AddShipBrokerCore: shared services, then one Add<Feature> line per feature
  BrokerPolicy.cs                            AddBrokerPolicy<T>: binds a policy.json section the same way for every feature
  IAccountDirectory.cs, DirectoryAccount.cs  the directory every feature uses, plus its outcomes
  IBrokerMailer.cs, BrokerMail.cs            mail, for features that send it
  AccountPolicy.cs                           accounts that never use SHIP (built-in, disabled, computers)
  Operations/      IBrokerOperation, the router, BrokerRequests helpers, BrokerOperationOptions, PingOperation
  Sessions/        session tickets, SessionResolver (session ticket to account)
  OneTimeCodes/    codes the broker mails to prove someone reads a mailbox
  DirectoryText/   LDAP filter and DN escaping, login names, photo data URLs
  Passwords/       sign-in with a password, password changes, CredentialGate, SignInThrottle
  PasswordQuality/ SHIP's own rules for new passwords (PasswordRules): PasswordQualityChecker, breached passwords (HIBP)
  Entra/           sign-in with Microsoft Entra ID: token checks, signing keys, account matching
  Registration/    self-registration
  Questions/       security questions: answer formats (PWM's and SHIP's), where answers are stored, setting them up
  Authenticator/   authenticator apps (TOTP): formats (PWM's and SHIP's), storage, setting one up, the second sign-in step
  Recovery/        forgotten passwords and recovery profiles
  Profile/         reading and editing your own profile and photo
  ContactVerification/  confirming a new recovery email with a code (My profile and self-registration)
  Admin/           the directory admin console: users, groups, computers, OUs, the tree and the attribute editor
  AdminCreate/     creating users, groups, OUs, contacts and computers in the console, and object templates
  Queries/         saved queries, the built-in query pack and bulk actions in the admin console
  ImportExport/    CSV and LDIF exports of lists and query results, and CSV imports (preview, plan, apply through the console's own operations)
  AdminLifecycle/  the console's Copy (users), Rename, Move and Delete, with their own policy section
  RecycleBin/      the console's Deleted page: the AD Recycle Bin's deleted objects and restoring them
  PasswordPolicies/ fine-grained password policies (PSOs) in the console, and people's own rules when they change a password
  History/         the History tab (attribute history from replication metadata) and the Activity page (SHIP's own events)
  AdminDelegation/ the Permissions tab, effective access estimates and the Delegate control wizard (security descriptors read and written by SHIP itself)
  AdminLockout/    a user's sign-ins on every DC and the lockout source finder (the Security log)
  Hygiene/         the Stale accounts page and scheduled stale account cleanup (CleanupRuns, run by CleanupWorker), with its reports
  Family/          kids' accounts: the console's Family page, My family for parents, schedules and bedtime (FamilyScheduler, run by FamilyWorker)
  Reports/         the Reports page's enrollment and usage reports
  Mail/            the mail settings and the wording of emails (MailComposer); the host supplies the mailer and stores the password
  Settings/        the Settings area: schema from policy classes, settings.* operations, live policy reload
  PwmImport/       reading a PWM configuration (PwmConfiguration.xml) and mapping it to Settings changes
  People/          people search: finding colleagues, their cards and the org chart
  AppTiles/        app tiles on Home (links to other apps, per group) and the apps that use the same password after a change
  Helpdesk/        the helpdesk: helping callers after checking it's them, and set-password links
  Notifications/   security notices (SecurityNotices) and password expiry reminders, sent in the background (NotificationWorker)
  SecureAccount/   "Wasn't me" links in security emails (issued and checked here), and the policy for them
  Observability/   audit forwarding to syslog (AuditForwarder and its logger provider) and the counts the portal's /metrics asks for
```

A feature folder holds everything that belongs to the feature and nothing else:

- `I<Feature>Directory`: the directory calls only this feature needs, with their `<Action>Outcome` enums. Don't grow
  `IAccountDirectory`.
- `<Feature>Policy`: its `policy.json` section (see below).
- Shared services for the feature's operations, if any (`CredentialGate`, `RecoveryCoordinator`, `ProfileWriter`,
  `AdminGate`), and one `<Name>Operation` class per operation.
- `<Feature>Services`: one `internal static Add<Feature>(this IServiceCollection services, IConfiguration policy)` that
  binds the policy, then registers services, then operations. Add one line for it in `AddShipBrokerCore`.

## Shared seams

- **Broker policy:** settings an admin controls on the DC (registration OU, admin group, editable attributes) go in
  `C:\ProgramData\SHIP Broker\policy.json`. Each feature has one section and one policy class: a `SectionName` constant, a
  `policy.json` example in its summary, defaults set as property initializers and stated as "Default: ..." in each
  property's summary, and lists typed `IReadOnlyList<string>`. Bind it with `services.AddBrokerPolicy<T>(policy, T.SectionName)`
  so a configured list replaces the default (lists of groups of settings too, at any depth). Document every setting in the feature's table in [broker.md](broker.md).
  policy.json is read strictly (unknown section or setting names, a section that isn't an object, null or a list for a
  single setting, anything but a JSON array for a list, a choice that isn't one of its names, and durations not written as
  hours:minutes:seconds are refused), so a feature needs no checks of its own for those; [broker.md](broker.md) lists the rules.
  Tests pass policy values as a dictionary, like `["Registration:Enabled"] = "true"`, with `BrokerPolicy.EmptyList` for an
  empty list (a null value leaves the setting out).
- **Mail:** broker operations that send mail use `IBrokerMailer` and must cope with `IsConfigured == false` by telling the
  user the feature isn't available. Build the message with `MailComposer` from a `MailTemplateKind` in Ship.Core's
  `MailTemplates` catalog (default subject and text, the placeholders it may use and the ones it must), so admins can
  change its wording in Settings (Emails) and preview it; a new email adds its kind and default wording there. Tests
  register a `FakeMailer` through `TestBroker.Create(..., services: ...)`.
- **Security notices:** after a change an account's owner should hear about has succeeded, call `SecurityNotices.ByOwner`
  (with the request, so the notice can say which IP address it came from) or `ByAdmin` with a `SecurityEvent`, and add a
  switch for it to `NotificationsPolicy`. It only queues the notice; `NotificationWorker` (run by the host in the
  background) looks up the addresses and sends it, so a notice can never slow down or fail the change. Portal clients pass
  the browser's address (`ClientAddress.Value`) with `BrokerClient.CallAsync(..., clientAddress:)` for such requests; it
  travels as `BrokerRequest.ClientAddress`, which the broker refuses unless it's an IP address and only ever puts in a notice.
  Tests that check what was sent start the worker themselves (`built:` in `TestBroker.Create`).
- **Errors:** generic failures use `BrokerErrorCodes` (`InvalidRequest`, `InvalidSession`, `Denied`, ...). Anything
  specific to a feature goes in its `<Feature>ErrorCodes` class in Ship.Channel. Wire strings never change once released.
- **Security emails:** a message that tells an account's owner about a change to their account (a password reset, a new
  recovery email, a new sign-in) ends with the "Wasn't me" link: give its template a `{SecureLink}` paragraph (with
  `SecureLinkValue` in `MailTemplates`) and fill it with `composer.SecureLinkFor(account)`. That's null when links are off
  or there's no portal address, which leaves the paragraph out, and never fails the mail. Links in emails use
  `PortalAddress` (`Notifications:PortalAddress`), never a setting of their own. Only put it in mail to the account's owner. The portal ends sessions through `SessionRevocations`
  (password changes and resets already do), never by editing `SessionActivity` directly.
- **New passwords:** every operation that sets a password someone chose calls `PasswordQualityChecker.CheckAsync` (SHIP's
  `PasswordRules`) after its proof is checked and before the directory call, and answers a refusal with
  `verdict.ToResponse(request)`. The page keeps the refusal as a `PasswordRefusal` on its `PasswordCheck`, so the
  checklist shows the reasons until the password changes. Admin flows decide warn or enforce from `AdminResets`.

## Active Directory code

Every feature file in `src/Ship.Broker` works the same way:

- Each call is `Task.Run(() => AsUser(account, connection => ...))` or `Task.Run(() => AsBroker(connection => ...))`, so
  the identity is visible at a glance. Use `AsUser` (S4U as the signed-in user) whenever the user could do it themselves,
  and `AsBroker` only for what they can't, as `ActiveDirectory.cs` explains.
- Map the LDAP result codes you expect to the feature's outcome enum and let anything unexpected throw: the channel logs it
  (event 2006) and the portal shows a generic error.
- Use the shared helpers in `ActiveDirectory.cs` (`FindUserByLogin`, `FindUserBySid`, `PasswordState`, `UnicodePwd`,
  `Replace`, `Text`, `FileTime`) rather than writing your own, and clear password bytes when you're done with them.
- Attribute lists that build on another file's list (`[.. AccountAttributes, ...]`) must be properties built on first use
  (`private static string[] X => field ??= [...]`): static field initializers in different partial files run in no
  guaranteed order.
- Keep it thin. No decisions here: what may be done, to whom, is decided in Ship.Broker.Core where it can be tested.
- **Direct LDAP mode** implements the same interfaces in `src/Ship.Ldap/Directory/LdapDirectory.<Feature>.cs` and registers
  them in `DirectLdapServices`, so a new directory interface goes into both. There is no `AsUser` there: every call is
  `AsServiceAccount`, and a write the broker would make as the user returns `InsufficientRights` (or `AccessDenied`) so
  Ship.Broker.Core's allow-lists decide, as they do when AD refuses the user. Filters from Ship.Broker.Core are written for
  AD; `OpenLdapFilter` rewrites them for OpenLDAP and refuses anything it can't express. Test with `FakeLdapServer` and
  `LdapBroker` (`tests/Ship.Tests/Ldap`).

## Logging

Use source-generated `[LoggerMessage]` methods, declared `private static partial void Log<What>(ILogger logger, ...)` in the
class that logs, with the exception (if any) as the second parameter. Event IDs are fixed per feature range and listed
in the table in [broker.md](broker.md#7-event-ids); add new ones there. Phrase refusals as "<what> refused for {Account}: {Reason}." (naming the account
whenever there is one) and Active Directory refusals as "Active Directory refused <what> for {Account}: {Result} ({Reason}).".
Never log passwords, codes, tokens or attribute values.

**Who and what.** The router runs every request inside an `AuditScope` (`Ship.Broker.Core.Operations`), which the event log
writes as lines of their own before each event's message (`Actor:`, `ActorSid:`, `Targets:`); the Activity page and each
object's SHIP activity find events by those lines, never by message text. So a feature doesn't put identifiers in its
messages for that, but it does tell the scope who and what a request is about, once it knows for sure: `SessionResolver`
and the sign-in paths call `AuditScope.SetActor` when a session or a proof names the account, and the code that resolves
the object an action is about calls `AuditScope.AddTarget(objectGuid, sid)` (`AdminObjects.ReadAsync`,
`AdminActions.ReadUserAsync`, `AdminAttributeSheets.ReadAsync`, `CredentialGate`, the recovery lookups,
`RecycleBinActions.ReadDeletedAsync`, `PasswordSettingsObjects.ReadAsync` and `HelpdeskTargets.ReadAsync` already do), and
`AuditScope.AddPrimaryTarget` for an object it just created (or the deleted object a restore is about). A loop over many objects wraps each one in
`using (AuditScope.Item())` (or `AuditScope.Focus(...)`, naming that object and what it's changed with), so an object is
only named in its own events, and a read that only looks (the History tab) wraps it in `Item()` too, so looking isn't
recorded as something done to the object. Work that runs in the background after a request (security notices, expiry
reminders) starts a scope of its own with `AuditScope.Begin` inside its own async method, so it never leaks into the next
item: a security notice carries the actor of the request that queued it (`AuditScope.CurrentActor`) and names the account
it's about.

| Range | Feature |
|---|---|
| 1000s | Sign-in and passwords |
| 2000s | Channel |
| 3000s | Service |
| 4000s | Self-registration |
| 5000s | Profile editing (5100s: confirming a new recovery email; 5200 to 5219: signed-in sessions and "Wasn't me" links, 5210 and up written by the portal) |
| 6000s | Forgotten passwords (6100s: security questions and recovery profiles; 6200 to 6249: notifications; 6300 to 6319: forgotten usernames and the wording of emails; 6400 to 6429: push channels) |
| 7000s | Directory admin console (7100s: groups, computers, OUs and the attribute editor; 7200 to 7249: copying users, renaming, moving and deleting; 7250 to 7299: creating objects; 7300s: LAPS and BitLocker; 7350 to 7399: saved queries and bulk actions; 7400 to 7449: a user's Account and Organization tabs and the reset dialog; 7450 to 7479: the AD Recycle Bin; 7480 to 7499: fine-grained password policies; 7500 to 7529: the History tab and the Activity page; 7530 to 7559: the Permissions tab and Delegate control; 7560 to 7599: the helpdesk; 7600 to 7619: who may use the console from where, and admins' changes to their own account; 7620 to 7639: a user's sign-ins across DCs and where lockouts come from; 7640 to 7659: stale accounts, scheduled cleanup and reports; 7660 to 7679: family accounts; 7680 to 7699: import and export) |
| 8000s | Settings (policy changes; 8020 to 8039: the portal's own General settings and Dock hosts, written by the portal; 8100 to 8199: the PWM import; 8200 to 8219: app tiles on Home, 8210 and up written by the portal) |
| 9000s | People search (9100 to 9109: admins' pins, written by the portal) |

Entra sign-in uses 1100 to 1199, authenticator apps 1200 to 1299, password rules 1300 to 1349, the bot check 1400 to 1419, the broker installer 3100 to 3199, direct LDAP mode
3200 to 3299, the portal's remote install ("Install it for me") 3300 to 3399, finishing setup (the setup wizard's admin group, the
setup code and finding the domain controller) 3400 to 3419 (the portal writes the bot check's, the remote install's, direct LDAP's and
setup's 3410s to its own log; list them in broker.md all the same), the PWM import 8100 to 8199, and audit forwarding 8300 to 8309 with the portal's metrics 8310 to 8319. docs/broker.md has the one table of
every event; an ID is used for one meaning only, though the broker's and direct LDAP's directory classes share the IDs of
the events they both write (for example 7005 when the directory refuses an admin change).

## Settings

Every setting an admin can change lives in a feature's policy class, and the Settings area builds its screens from those
classes, so a feature never builds its own settings page:

- Mark the class `[SettingsSection("Forgotten passwords", Description = "...", Order = 40)]` and describe each property with
  `[Display(Name = "...", Description = "...", GroupName = "...", Order = n)]`. Validate with DataAnnotations (`Range`,
  `RegularExpression`, `Required`, `MaxLength`). Use `[SettingEditor(SettingEditor.Group)]` and friends (in
  `Ship.Broker.Core.Settings`) when the type alone doesn't say how to edit it. Nested objects and lists of objects (for
  example recovery profiles) are fine; describe their properties the same way.
- Secrets never go in a policy class. Store them like the mail password (DPAPI file readable only by SYSTEM and
  Administrators) and expose a write-only `[SettingEditor(SettingEditor.Secret)]` property whose value is only ever "set" or
  "not set".
- Read policy through `IOptionsMonitor<T>.CurrentValue` at the moment you need it (never cache it in a field or a
  constructor), so a change saved in Settings applies right away without restarting the broker.
- Rules between settings ("CreateIn is needed when Enabled") go in `IValidatableObject.Validate` on the policy class.
  Checks that need the directory or the admin (for example "don't lock yourself out") are an `ISettingsCheck`; buttons
  such as "Send test email" are an `ISettingsAction` for the section; the host stores secrets through an `ISettingSecret`.
  Register them in the feature's `Add<Feature>`. The portal shows an action as a test only when its section and key are
  listed in `SettingsActionPanels`; anything else counts as real work, set apart under "Run now" and confirmed first, so add
  a new test action there too.
- Settings sends back field errors by path (`Profiles[0].Name`) and refuses a save made from an older copy. Hand edits to
  policy.json are validated the same way; one that fails keeps the last good settings, and Settings saves nothing
  (`settings_file_pending`) until the file reads again, so it never writes over the edit. A section that can't be read at all
  is shown as an error with no values and can't be saved, only fixed by hand or reset to its defaults (`settings.reset`).
- A setting or section written in policy.json stays written when it's saved back to its default, and a save can name
  settings to write even at their defaults (`KeepWritten`); `SettingsSection.Written` says what's written. The setup wizard
  counts a step as done from that, so don't drop written settings when changing how sections are saved.
- When a section needs something only the portal knows (a redirect URI to register, a certificate to download), add an
  `ISettingsPanel` in the portal for the section key: read-only values with copy buttons, links and actions, shown under
  the section's settings. Don't build a separate settings page.
- Settings that only affect how the portal looks (site name, logo, colors) are portal settings, kept in the portal's
  `/config` folder; everything that decides who may do what stays in broker policy, even when the portal enforces it
  (the bot check's `ProofOfWork` section: the portal asks the broker for it and uses the defaults when it can't). The
  wording of emails is broker policy too (`MailTemplates`), since the broker sends them.

## Portal UI

Pages look and read like one app. Before adding a page, look at `ChangePassword.razor`, `Forgot.razor` and `MyProfile.razor`.

- **Title:** `<ShipPageTitle Text="My profile" />` (it adds the site name an admin chose in Settings), not `<PageTitle>`.
- **Layout:** start with `<PageHeader Icon=... Title=... Color=...>explanation</PageHeader>` using the same icon and color as
  the feature's Home tile; put forms in `<MudPaper Class="pa-6" Outlined="true">` inside `ship-narrow` (or a wider container
  for dashboards and tables); put secondary links in `<div class="ship-page-footer">`. Success states are an outlined
  `MudAlert` plus one full-width filled button with an arrow.
- **Public and sign-in pages** (sign in, the code and set-up steps, recovery codes, forgot password, change password,
  create an account) all use `<AuthShell Title=... Subtitle=... Footer=...>` instead: one card with the logo, labels above
  the fields, alerts as `ship-auth-alert` (`-info`, `-success`), and the other ways in (sign in, forgot, change) in the
  footer. The static ones use plain HTML fields in `ship-auth-form`; the interactive ones use MudBlazor fields, which the
  card styles the same way.
- **Shared pieces** (`Components/Common`): `PasswordChecklist` with a `PasswordCheck` for every new-password field;
  `FormProblems` for what a form says when something's missing; `AuthenticatorSetupSteps` and `RecoveryCodeList` for adding
  an authenticator app and keeping recovery codes (their copy and print buttons are plain `data-ship-copy` /
  `data-ship-print` markup run by `ship.js`, so they work on static pages too);
  `ShipText` for dates (`Date`, `DateTime`, `Relative`), initials and the standard error messages (`Describe`,
  `Unavailable`, `TooManyAttempts`); the scoped `ClientAddress` for per-client limits (never `HttpContext` in a component).
  Admin, Settings and query calls go through the scoped `AdminClient`, `SettingsClient` and `QueriesClient`, which build
  the session with `ShipClaims.ToSessionRequest(user, clientAddress)` (the address SHIP can vouch for, from an explicit
  `TrustedProxyNetworks` only) so the broker can apply `Admin:AllowedNetworks`; a new admin operation's client does the same.
  An anonymous form that makes the broker work (mail a code, create something) puts a `BotCheckStatus` on the page and
  passes its `TakeProofAsync()` to its client, which checks it with `BotCheckService` before calling the broker and answers
  a refusal like any other failure.
- **Status:** `<StatusBadge Text=... Tone=... Icon=... Hint=...>` (soft tint, readable in both themes) for an object's state,
  and only for what's out of the ordinary: Disabled, Locked out, Expired, Protected, never "Enabled" on every row. Colors come
  from the theme's status palette in `ShipTheme` (`Success`, `Warning`, `Error`, `Info`, all AA as text in light and dark);
  don't hard-code hex colors in pages.
- **Directory admin console:** `AdminLayout` draws the console's menu (`AdminRail`, a drawer below 961 px) from
  `AdminShell.Sections`; a new section goes there. Pages start with `<ShipPageHeader Title=... Crumbs=...>` (explanation as
  the child content, the page's actions in `Actions`, the primary one filled); object pages with `<ObjectHeader>` (icon or
  initials, name, `Sub` for what and where, `Badges`, a command bar in `Actions`, alerts in `Notes`) and their sections
  with `<ObjectSections Items=... Current=...>` over a plain `ship-work-area` (no tabs container, no card around the cards).
  `AdminShell` (scoped) keeps the trail behind an object's breadcrumbs: lists start one, objects add to it, so the way back
  is the exact list, search and page, and the menu marks the section it was opened from. List rows mark their link with
  `data-ship-row="{id}"` and call `RevealReturnedRowAsync()` once their rows are shown. Tables are `Dense="true"`, dates
  get `ship-nowrap` (or the date with the time under it), a column that's empty on every row is left out, and toolbars only
  render while something is selected. Lists keep their search, page and switches in the address (query string), so the
  way back shows them as they were. Lists search with `<SearchBar>` (their filters as its child content), show
  `ListSkeleton` while loading (in `NoRecordsContent`, passing `MudTable` `Loading` only while rows are already shown, or
  it shows a bare progress bar instead) and `EmptyState` when there's nothing; details lists (`dl.ship-details`) show a missing
  value with `<DetailValue>`. Alerts use MudBlazor's default (tinted) variant.
- **Command palette and pins:** Ctrl+K (Cmd+K on a Mac) or the app bar's search button opens `CommandPalette`; what it
  offers is built by `PaletteCatalog`, and only admins (the broker's clear yes) get console pages, Settings, the directory
  search (`AdminClient` as the admin) and pins. A new console section in `AdminShell.Sections` shows up there by itself; a new
  Settings section needs a line in `PaletteCatalog.SettingsSections`. Quick actions only open a page's own dialog
  (`/admin/users/{id}?do=reset|unlock`, which the page drops from the address), never act by themselves. Pins (`AdminPins`)
  hold a kind and a GUID or query id, never an address; `PinButton` sits in `ObjectHeader` and on a query's page.
- **Installable app:** the manifest (`/manifest.webmanifest`) and service worker (`/sw.js`, from `Pwa/sw.js`) come from
  `PwaEndpoints`. The worker only caches the static shell under `/_content/`, `/_framework/`, `/js/`, `/icons/` and single
  files at the root, and only files served as immutable (fingerprinted, so reference them with `@Assets`), never pages,
  `/_blazor`, `/api` or anything with a query string; keep it that way, and extend
  `ShipScriptTests` when the rules change. A new release's worker waits and takes over on the next page load.
- **Accessibility:** headings follow the page (`HtmlTag="h2"` for card and dialog titles under the page's h1, h3 below
  that); anything a tooltip says is also in the text or the accessible name (a `ship-sr-only` span or `aria-label`); a
  search or action whose result only shows visually gets a `role="status"` line (MudBlazor's snackbars already are one).
  Keep the global focus ring and reduced-motion rules in `app.css`; don't add `outline: none` without a
  visible replacement. A file upload is a real button that calls `ship.openFilePicker` on a `ship-sr-only` file input with
  `tabindex="-1"`, never a label over the input (keyboard focus would land on something nobody can see).
- **Theme:** System, Light or Dark from the app bar's theme menu (`ThemeMenu`; in `AccountMenu` on phones). Light or dark
  is remembered in the `ship-theme` cookie; System clears it and follows the device via `ship-theme-system`. The server
  renders it, so pages, the static sign-in pages included, never flash the other theme (`ThemePreference`). While light or
  dark is chosen, the device's setting doesn't change it. Plain-HTML pages post the choice to `/theme`
  (`ThemeChoiceForm`); the ones that show something only once (the new recovery codes) don't offer the theme menu, since
  its post reloads the page.
- **Home portal link:** an optional link back to the home page people came from (Settings › General, `PortalBranding.HomePortal`):
  a home button in the app bar, an item in the account menu and `HomePortalBackButton` on success states. It's a plain
  same-tab link (`target="_top"`, so it leaves a frame too) with `rel="noopener noreferrer"`; SHIP never calls it, and the CSP doesn't change. Keep the wording
  generic ("home portal"), never another product's name. An admin's accent
  must reach 3:1 against the light page (`ShipTheme.IsVisibleAccent`); the theme shades an older saved one until it does,
  and picks white, navy or black for text on it, whichever reaches 4.5:1.
- **Wording:** sentence case for headings, labels and buttons; "username", "sign in", "recovery email", "mobile phone",
  "authenticator app"; friendly, plain sentences; no em dashes. One name per idea: "sign in" (never "log on" or "logon"),
  "username". On the pages everyone uses (sign in and its steps, forgot password, create an account, change password,
  Home, My profile, People) never say "domain", "domain controller", "directory", "broker", "UPN", "OU" or "network
  account": use `ShipText.DescribeForEveryone` rather than `Describe` for errors there. Error codes and logged events keep
  their technical names; only what people read changes.
- **Behavior:** forms submit with Enter (`<form @onsubmit>` plus a submit button); buttons are never disabled just because
  the form isn't complete (only while busy): pressing one with something missing sends nothing, shows what each field needs
  next to it, names the fields in one line by the button (`FormProblems.Summary`) and moves focus to the first; server
  errors show right above the button. Buttons show progress text while busy ("Saving…"); anything that can't load says so
  and offers "Try again"; large payloads go over HTTP endpoints, not the Blazor connection (32 KB limit). Mark state read
  during prerender `[PersistentState]` so the broker is asked once.
- **Phones (390 px first, then 360 and 768):** below 600 px the app bar is the logo and one account menu (`AccountMenu`), and
  dialogs fill the screen with their actions pinned at the bottom (`app.css`, nothing to do per dialog). Admin lists are
  `MudTable`s with `Breakpoint="Breakpoint.Xs"` and `Class="ship-card-table"`: mark the name cell `ship-card-main`, cells a
  phone can do without `ship-card-hide` (and columns only worth showing from 960 px `ship-col-wide`), so each row becomes a
  compact card instead of label and value lines. A page's sections that don't fit as tabs or a sidebar get a
  `SectionPicker` on phones. Give `MudTabs` `MinimumTabWidth="0px"` so labels aren't cut. Don't use `AutoFocus` on search
  boxes (it opens the keyboard over the results): wrap them in `DesktopAutofocus`. Touch targets are at least 24×24 px,
  44 px where there's room.
- **Dev harness:** `DevHarness` in the tests serves the portal against the fake directory on `http://127.0.0.1:5400` (or
  `SHIP_DEV_PORT`); add your feature's policy there so it can be clicked through, Settings included. A second method serves
  it in direct LDAP mode over `FakeLdapServer` (`SHIP_DEV_LDAP_FLAVOR`, and `SHIP_DEV_LDAP_SETUP=1` to click through setup).
  `SetupHarness` serves an unpaired portal the same way, with a pretend domain controller behind "Install it for me" and
  "Find my domain controller" (127.0.0.1 counts as the home network, so no setup code), and
  `Serve_a_freshly_paired_portal_for_the_setup_wizard_for_manual_testing` a paired one with no policy.json yet, to click
  through `/setup/wizard`. Never listen on anything but 127.0.0.1 during development.

## Tests

CI runs `Ship.Tests` in four parts on four runners (`.github/scripts/test-shard.sh`), then the `Build` check passes only
when all of them and the analyzer build did. Classes are dealt out by their times in `.github/scripts/test-timings.txt`
and new ones by a hash of their name; the script fails if the parts don't list every test exactly once. To refresh the
times, download a run's `test-timings-*` artifacts and put their lines in that file.

Broker tests follow one pattern (see `TestBroker`): a `FakeDirectory`, a clock from `TestBroker.Clock()`, the feature's
policy as a `_policy` dictionary that tests adjust before their first request, a broker created on first use, and the
shared `SendAsync` and `SignInAsync` helpers. `FakeDirectory` is partial: add `FakeDirectory.<Feature>.cs` implementing the
feature's directory interface, and `TestBroker` serves it automatically. Pass `logs:` to check the audit trail.

Tests must pass on a busy machine (the full suite runs in parallel, often next to a build). Move the fake clock instead of
waiting on the real one; wait for a condition with a generous bound instead of a fixed sleep (mail and pushes sent in the
background: `FakeMailer.CountAfterSettlingAsync(expected)` and `FakePush.CountAfterSettlingAsync(expected)` wait until that
many were sent, then a moment more for any extra); and keep speed checks relative (against a baseline measured in the same
test) rather than an absolute budget.

`deploy/install-broker.ps1` must stay plain ASCII (the setup page's command hashes it as text) and work in Windows
PowerShell 5.1 as well as PowerShell 7. `BrokerInstallTests` runs it with `-WhatIf` on Windows; also run
`Invoke-ScriptAnalyzer deploy/install-broker.ps1` after changing it. Only ever run it for real on a test server.

## Rules every change follows

1. **The broker decides.** Anything that changes the directory, or reads something the user couldn't read themselves, is a
   broker operation that checks proof itself: a session ticket (`SessionResolver`), a password (`CredentialGate`), or a
   one-time code the broker issued. Never trust a username, SID or role the portal sends.
2. **Act as the user when you can.** Reads and writes on behalf of a signed-in user run as that user (`AsUser`, S4U
   impersonation), so AD's own permissions apply. Only fall back to the broker's own rights (`AsBroker`) for things users
   can't do themselves (self-registration, forgotten password), and then restrict it with an explicit allow-list.
3. **Never reachable from anonymous flows** unless an admin explicitly allows it: built-in accounts (`AccountPolicy`) never;
   accounts with `adminCount=1` and members of protected groups only through a recovery profile that names them and
   requires the stronger methods it lists; and never anything outside the OUs the admin configured.
4. **No secrets in the container,** in configuration, logs, exceptions or test data. Records carrying passwords or codes
   override `ToString()`. Log usernames and outcomes, never secret values.
5. **Same answer, same time** for failures that would otherwise reveal whether an account exists (`CredentialGate.FailAsync`).
6. **Event log IDs** come from the feature's range above, and each one is listed in broker.md.
7. **Tests:** cover the decision logic in `Ship.Broker.Core` with `TestBroker`, and the portal flow with `PortalWithBroker`.
   Add cases that would fail without the change; don't test framework behavior. The Windows `ActiveDirectory` code can't run
   in CI; keep it thin and describe what needs a live test in the pull request.
8. **Build cleanly:** `dotnet build Ship.slnx` with zero warnings (warnings are errors) and `dotnet test --solution Ship.slnx`.

## Pull requests

- **Review locally before every push.** Before opening a pull request or pushing new commits to one, run a local
  code-review agent over the branch diff, fix what it finds, and repeat until a review comes back clean. Only then push.
  Copilot's review on GitHub is the final check, not the first.
- One feature per branch and pull request, against `main`.
- Copilot reviews every push. Address each comment (fix it, or reply with the reason it doesn't apply) and resolve the
  thread. The `Build`, `Docker image` and `Owner approval` checks must pass. Changes under `.github/` also need a code
  owner's review (`.github/CODEOWNERS` plus the ruleset), since a pull request could otherwise edit the owner approval
  workflow, whose review-event runs use the pull request's own copy. Copilot's approval doesn't satisfy that, so the
  owner's own `.github/` changes merge through the admin bypass, and Dependabot's Actions updates need the owner's
  approval.
- Write titles, descriptions, commit messages and replies the way a person would: plain language, no em dashes, and no
  "[Copilot]" prefixes.
- The wiki is published from `docs/wiki` by `.github/workflows/wiki.yml` on every push to `main` that changes it (edits
  made in the wiki's own editor are replaced). Update the guide pages there when a change affects what they describe, and
  take screenshots from the dev harness, never from a real directory.

## Releasing

A release is a version tag on `main`. Pick the next version (`1.2.3`, or `1.2.3-rc.1` for a prerelease), then tag the
merged commit and push the tag:

```bash
git switch main && git pull
git tag -a v1.2.3 -m "SHIP 1.2.3"
git push origin v1.2.3
```

The **Release** workflow (`.github/workflows/release.yml`) then:

1. refuses tags that aren't on `main` or don't look like `vX.Y.Z`,
2. builds and tests everything, and publishes `ship-broker.exe` with that version,
3. writes `SHA256SUMS` and creates a GitHub artifact attestation for `ship-broker.exe` and `deploy/install-broker.ps1`,
4. builds the portal image with the version and both hashes baked in (`/app/broker-release.json`, read by `BrokerRelease`),
   and smoke tests it; that's how the setup page knows which broker belongs to it and can offer the one-paste install,
5. writes `broker-manifest.json` (the version, the commit and the SHA-256 of each broker file) and checks that, signed with
   a key made for the run and thrown away, it passes the broker's own `ReleaseVerifier`,
6. signs the manifest with the release key in the **Sign manifest** job (only when `BROKER_SIGNING_KEY` is set, see below),
7. creates the GitHub release with `ship-broker.exe`, `install-broker.ps1`, the Linux brokers, `SHA256SUMS`,
   `broker-manifest.json` and, when signed, `broker-manifest.sig`,
8. pushes `joshlove007/ship:1.2.3` and `latest` (prereleases only get their version tag) when the `DOCKERHUB_TOKEN`
   secret is set. Pushes to `main` publish `joshlove007/ship:main` and `sha-...` tags, never `latest`.

To try it without publishing anything, run the workflow by hand (Actions, Release, Run workflow) on any branch: it builds,
tests and smoke tests a `0.0.0-dryrun` (or the version you enter) and uploads the files as the `release-files` artifact,
but creates no attestation, release or image tag. If the image push fails after the release was created, re-run the failed
job rather than tagging again.

Never move a tag or replace a release's files: every portal image of that version pins their hashes, so its install command
would refuse them. Fix forward with a new version instead. Releases aren't Authenticode-signed yet; the workflow marks where
signing goes once there is a code-signing certificate.

### Release signing keys

A broker updates itself from the portal only to a release whose `broker-manifest.json` is signed by a key compiled into the
broker (`ReleaseKeys.Pinned` in `src/Ship.Broker.Core/Updates/ReleaseKeys.cs`). The portal only asks for a version; the
broker downloads from the fixed GitHub address, checks the signature over the manifest's exact bytes (ECDSA P-256,
SHA-256, DER), the product, repository and version, that the version is newer than the one running (a prerelease only for a
broker that runs one), and the file's SHA-256. Until a key is pinned, brokers say they can't update themselves and the portal
keeps offering the command to paste.

There are two keys: the **release key**, which the workflow signs with, and a **spare**, kept offline for when the release
key has to be replaced. Neither private key is ever committed, and only the release key is ever on GitHub.

Setting them up, once:

1. On your own computer, in PowerShell 7: `pwsh ./deploy/new-release-key.ps1 -SetGitHubSecret`. It makes both pairs,
   writes the private keys to a new folder only you can read (`~/ship-release-keys` unless you pass `-OutputFolder`),
   stores `release-key.pem` as the `BROKER_SIGNING_KEY` secret of the `release` environment with the GitHub CLI (without
   it ever showing on screen), and prints only the two public keys. Without `-SetGitHubSecret`, add the secret yourself:
   Settings, Environments, `release`, Add environment secret, name `BROKER_SIGNING_KEY`, the whole contents of
   `release-key.pem`.
2. In Settings, Environments, `release`: under Deployment branches and tags choose "Selected branches and tags" and add the
   tag rule `v*`, so no branch can use the secret. Keep "Allow administrators to bypass" off.
3. Put both private keys in the password manager, then delete the folder.
4. Paste the two public keys the script printed into `ReleaseKeys.Pinned` and merge that like any change. The release key
   comes first; the order doesn't matter to the check.

The first release built after that is the first one brokers can update to by themselves. Brokers older than it have no
self-update yet, so each one is upgraded once more with the pasted command.

The Sign manifest job warns when the secret is missing (the release then goes out unsigned) and when the key it signed
with isn't one the release pins.

**Rotating:** make a new pair with the script (a new `-OutputFolder`), pin the new public key next to the old ones, and ship
that release signed with the old release key. Once brokers run it, remove the old key from `ReleaseKeys.Pinned`, replace the
secret and release again. **If the release key leaks,** delete the secret at once, put the spare in its place, and ship a
release that drops the leaked key; brokers keep accepting the leaked key until they run that release, and an attacker would
still need the GitHub account to put files at the release address.

