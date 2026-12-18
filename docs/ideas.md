# Feature ideas

A researched list of ideas toward replacing PWM, LAM and ADUC/ADAC and going beyond them. The curated plan is in
[TODO.md](../TODO.md); IDs (A1, B7, C2...) match.

**Legend**
- **Category** is the section heading.
- **V** is value (H/M/L). **E** is effort (S/M/L/XL).
- **⭐** marks the 26 I think are the best next candidates.
- **Fit codes** (how each idea fits the broker model):
  - **U**: runs as the signed-in user or admin via S4U, so AD's permissions decide and the broker gains no new rights.
  - **R**: read-only, as the user.
  - **P**: portal only.
  - **B+**: needs a new operation using the broker's own (LocalSystem) rights; the scoping to keep it least-privilege is given.
  - **⇄**: needs data from other DCs. An S4U token can't authenticate to another DC unless delegation is set up. Either run a broker on each DC, or let the broker read non-confidential attributes with its own rights.

One doc inconsistency: `architecture.md` still says anonymous flows run as the `SHIP-SelfService` gMSA, while `broker.md` says LocalSystem.

---

## A. ADUC / ADAC replacement

### Object basics and navigation
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| A1 ⭐ | Syntax-aware Attribute Editor | Lists every attribute the object's class allows, set or not, using the schema. Editors match the syntax: multi-valued lists, integer/large-int, boolean, GeneralizedTime/FILETIME shown as dates, DN picker, octet strings as hex with upload/download, SID and GUID decoded, flags decoded (userAccountControl, groupType, sAMAccountType, msDS-SupportedEncryptionTypes, systemFlags). "Writable only" filter uses `allowedAttributesEffective`. | H | L | U. Hard-deny `unicodePwd` and krbtgt. Require a recent sign-in or passkey for servicePrincipalName, delegation attributes, sIDHistory and adminCount. |
| A2 | Advanced Features toggle | Shows hidden containers (System, LostAndFound, Program Data, `showInAdvancedViewOnly`) and an Object tab: canonical name, created/modified time, USNs, GUID, SID. | M | S | R |
| A3 | OU/container tree navigator | Lazy-loaded tree with object counts, breadcrumbs, filter and context menus; links to the list views. Extends the in-progress OUs work. | H | M | R/U |
| A4 ⭐ | Object creation templates | Wizards for user, group, OU, contact and computer. Templates set naming rules (first.last, sAM name of 20 characters or fewer, UPN suffix), default OU and groups, a generated first password with "must change", and default attribute values. | H | M | U (needs Create Child on the OU). The generated password is shown once. |
| A5 ⭐ | Copy user | Like ADUC's Copy: copies OU, groups, address/company/department, profile path, logon hours and workstations; personal data is not copied. | H | S | U |
| A6 | Rename | Changes CN, display name, sAM name and UPN together, with a collision check. | H | S | U |
| A7 | Move (single and bulk) | Picker or drag-and-drop. If "protected from accidental deletion" blocks the move, explain why. | H | S | U |
| A8 ⭐ | Safe delete | Type-to-confirm. Shows what goes with it (subtree count, memberships). Tree delete is opt-in. Shows whether the Recycle Bin is on. | H | M | U. Passkey confirmation for subtree and privileged objects. |
| A9 | Protect from accidental deletion | Checkbox that writes the Deny Delete/DeleteTree ACE (and Deny DeleteChild on the parent). On by default for new OUs. | M | S | U (needs WRITE_DAC) |
| A10 | Object picker component | Reusable "Select users, contacts, computers, groups" with type filter, Check Names and recent picks. Used by A11, A20 and others. | H | M | R |
| A11 | Group membership, full parity | Members and Member Of tabs, expandable nested view, transitive membership via LDAP_MATCHING_RULE_IN_CHAIN, set primary group, bulk add/remove with a diff. | H | M | U. Recent sign-in or passkey before adding anyone to a protected group. |
| A12 | Group properties | Scope/type conversion following AD's rules, managedBy with "Manager can update membership list" (writes the ACE), mail, notes. | M | M | U |
| A13 | Contacts | Create, edit and delete contact objects; optionally show them in People search. | M | S | U |
| A14 | Remaining ADUC tabs | Dial-in (`msNPAllowDialin`, needed for NPS), Published Certificates (decode or remove `userCertificate`), RDS/Environment (read `userParameters`), Telephones and Address. The country picker sets c, co and countryCode together. | M | M | U |
| A15 | PowerShell equivalent ("ADAC history viewer") | Each action shows the matching `Set-ADUser`/`Add-ADGroupMember` command to copy. | M | M | P. Never includes secrets. |
| A16 | Deep links and object URLs by GUID | Every object gets a stable URL; back/forward and new tabs work. | M | S | P |

### Account and user settings
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| A17 ⭐ | Account tab parity | Account expiry date, logon hours grid (correct UTC shift), logon workstations, must change at next logon, never expires, "cannot change password" (an ACE, not the UAC flag), smart card required, sensitive/cannot be delegated, AES. | H | M | U. Red warnings and recent sign-in for DONT_REQ_PREAUTH, reversible encryption, PASSWD_NOTREQD and TRUSTED_FOR_DELEGATION. |
| A18 | Profile tab | profilePath, scriptPath, homeDirectory and homeDrive. Optionally create the home folder. | M | S (attributes) / L (folder) | U for attributes. Creating the folder means S4U reaching another server, which needs delegation, so leave it out or document it. |
| A19 | Reset dialog extras | Generated passphrase, show once, clipboard auto-clear, unlock checkbox, notify the user's recovery address and optionally their manager. | H | S | U |
| A20 | Organization tab | Title, department, company, manager (DN picker), direct reports (edited by setting each report's manager), link to the org chart. | H | S | U |
| A21 | Mail attributes without Exchange | `mail`, a proxyAddresses editor (SMTP: vs smtp: primary toggle), mailNickname, targetAddress and hide-from-GAL for Entra hybrid. Forest-wide uniqueness check to prevent Entra Connect sync errors. | M-H | M | U |
| A22 | Service accounts | gMSA/sMSA/dMSA view: allowed password retrievers, SPNs, encryption types, password age. Edit retrievers, create a gMSA (checks the KDS root key). | M | M | U. Never read `msDS-ManagedPassword`. |
| A23 | SPN editor | Forest-wide duplicate check (like `setspn -X`); warns that a user account with an SPN can be Kerberoasted. | M | S | U, recent sign-in |
| A24 | Delegation view | Unconstrained, constrained and resource-based constrained delegation, explained in plain English with risk badges. Read-only by default. | M | M | Edits are U with passkey confirmation. |

### Computers and devices
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| A25 | Computer details | OS and build, DNS name, resolved IP, location, managedBy, enable/disable, reset the computer account, prestage with "who may join". | H | M | U |
| A26 ⭐ | Windows LAPS viewer | Reads `msLAPS-Password`, the encrypted variant and legacy `ms-Mcs-AdmPwd`. Shows expiry, "Expire now", clipboard auto-clear. | H | M | U. AD decides who can read. Log every reveal and optionally email it. Recent sign-in. Check that DPAPI-NG decryption works under an S4U token on the DC. |
| A27 ⭐ | BitLocker recovery keys | Lists `msFVE-RecoveryInformation` per computer and searches by Key ID (like BitLocker Recovery Password Viewer). | H | S-M | U read. Every reveal is audited. |
| A28 | Accurate last logon | Takes the highest `lastLogon` across DCs (`lastLogonTimestamp` can be up to 14 days stale). Shows badPwdCount and lockoutTime per DC, like LockoutStatus.exe. | H | M | ⇄. Broker-own read of these non-confidential attributes is acceptable. |
| A29 ⭐ | Lockout source finder | Reads events 4740, 4771 and 4625 on the PDC emulator to show which device locked the account (for example a phone with an old Wi-Fi password). | H | M | B+: read the Security log only for those IDs and the requested user, for admins only (or the user's own events). Runs on the PDC's broker. |
| A30 | Offline domain join helper | Prestages a computer and produces a `djoin /provision` blob for homelab VMs. | M | M | U, run locally on the DC |

### Search and bulk work
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| A31 | Find dialog parity | Search by type (users, contacts, groups, computers, OUs, printers), condition builder, scope (domain/OU, subtree), ambiguous name resolution, raw LDAP filter mode with validation, paging. | H | M | R. Escape values from the builder; cap result sizes. |
| A32 ⭐ | Saved queries and a built-in pack | Saved per admin or shared. Built-ins: locked out, disabled, expiring, never logged on, password never expires, adminCount=1, empty groups, Kerberoastable, AS-REP roastable, unconstrained delegation, outdated OS. | H | M | R. Stored in portal config. |
| A33 | Column chooser and saved views | Column chooser, sorting and density, remembered per admin. | M | S | P |
| A34 ⭐ | Bulk actions | Select many, then enable/disable, move, add to group, set attribute, reset (a unique password each), set expiry or delete. Dry-run preview and a result per item. | H | M | U for each item, rate-limited, one audit event per item |
| A35 | CSV/LDIF import and export | Export any view. Import creates or updates users with column mapping, validation, a diff dry-run and template defaults. | H | L | U. Escape spreadsheet formulas on export; never export secrets. |

### Directory-level features
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| A36 ⭐ | AD Recycle Bin | Shows whether it's on (enabling is irreversible, so confirm). Browse Deleted Objects (`lastKnownParent`), restore to the original or another location, restore subtrees parent first. | H | M | U (needs the Reanimate-Tombstones right). Without the Recycle Bin, warn that attributes are lost. |
| A37 ⭐ | Fine-grained password policies | Create, edit and apply PSOs; show each user's resultant PSO (`msDS-ResultantPSO`). The change-password checklist uses the resultant PSO; today the code doesn't read it. | H | M | U |
| A38 | Domain password, lockout and Kerberos policy view | Read-only view of the domain defaults. | M | S | R |
| A39 ⭐ | Per-attribute change history | Uses `msDS-ReplAttributeMetaData` and `msDS-ReplValueMetaData`: when each attribute changed, on which DC, and when each group member was added or removed. Works without enabling auditing. | H | M | R |
| A40 | ACL viewer | Readable ACEs (SIDs, rights and GUIDs resolved, for example "Reset Password"), inheritance source, owner. Highlights GenericAll, WriteDACL, WriteOwner and DCSync rights. | H | L | R |
| A41 | Effective permissions | "What can X do on this object" from the DACL plus tokenGroups, and "who can reset passwords in this OU". | H | L | R |
| A42 ⭐ | Delegation of Control wizard | Common tasks (reset and unlock, group membership, create/delete users, read LAPS, join computers) granted to a group on an OU. Lists and removes existing delegations. | H | M | U (admin needs WRITE_DAC). This is what makes scoped helpdesk roles possible without new broker rights. |
| A43 | Replication status | Partners, last success/failure, error codes, like `repadmin /showrepl`. | M | M | R locally; ⇄ for other DCs |
| A44 | Sites, subnets, DCs and roles | Sites, subnets, site links, FSMO holders, global catalogs, functional levels, schema version. Read-only. | M | S | R |
| A45 | GPO links | Per OU: link order, enforced/disabled, block inheritance, inherited GPOs; GPO list with status. Read-only. | M | M | R |
| A46 | DNS zones and records | Browse AD-integrated zones with records decoded. Optionally add/edit A, CNAME and PTR records (useful in a homelab). | M | L | U on the local DC. DnsAdmins is effectively tier 0, so gate it. |
| A47 | Published printers and shared folders | Read-only, with search. | L | S | R |
| A48 | UPN suffixes and trusts | View, and add an alternative UPN suffix (ties to the registration `UpnSuffix` setting). | L-M | S | U (Enterprise Admin) |
| A49 | Schema browser | Classes and attributes with syntax, indexed, global catalog and confidential flags. Also feeds A1. | L-M | M | R |
| A50 | Multi-domain support | Domain picker, global catalog search, foreign security principals resolved. | M | L | Needs a broker per domain (S4U only works within the domain) |
| A51 | Authentication policies, silos and claims | Read-only view. | L | S | R |

## B. PWM parity (modules from PWM's settings categories)

| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| B1 ⭐ | Helpdesk module | Scoped search; a user card with lock/expiry/enrollment status; reset (random or typed), unlock, force change at next logon, clear answers/TOTP/passkeys, custom actions. | H | M | U. Clearing enrollment data is B+ and allowed only if AD shows the helpdesk user could reset that target's password. |
| B2 ⭐ | Caller verification | Before helpdesk acts, the broker sends a code to the caller's phone/email or checks TOTP or helpdesk-only security questions (PWM verification methods, Specops Secure Service Desk). | H | M | The broker generates and checks the code; the result is recorded in the audit log |
| B3 | Account Information page | Password last set and expiry, the policy that applies, lockout, account expiry, last logon, groups, enrolled methods, recent activity. | H | S | R |
| B4 | Forgotten username | Enter email or phone; the username is sent to the recovery address and never shown. | M | S | B+ read-only, with uniform responses |
| B5 | Account activation | Pre-created accounts are claimed by matching attributes (employeeID, date of birth) or by an invite link, plus a code; the user sets the first password. | H | M | B+ set-password only for accounts marked pending in the activation OU and younger than N days |
| B6 | Guest/sponsor accounts | Sponsors create guests in a Guest OU with a required expiry, extend or end them, and get reminders. | M | M | U if sponsors are delegated; otherwise B+ limited to the Guest OU with a maximum expiry |
| B7 ⭐ | Forced enrollment and profile check at sign-in | Requires the recovery email, questions or TOTP before continuing; skip limit; re-confirm every N days (Entra-style). Also covers missing required profile fields and an agreement page. | H | S-M | P plus the broker sign-in result |
| B8 | Self-delete or deactivate | Mainly for self-registered accounts: disable and move to a "Closed" OU rather than delete. | L | S | B+ limited to the registration OU |
| B9 | Shortcuts and app tiles | Links shown per group (like PWM shortcuts); doubles as a homelab launcher. | M | S | P |
| B10 ⭐ | Extra password rules | Beyond AD: minimum unique characters, maximum repeats, forbidden values and attribute parts, must/must-not regex, wordlist, minimum lifetime, custom rule text. | H | M | Enforced in the broker before set/change |
| B11 | Passphrase generator | Policy-aware suggestions in change, reset and helpdesk screens (PWM seed lists). | M | S | P |
| B12 | Password entry details | Show/hide, Caps Lock warning, custom guidance text. | M | S | P |
| B13 ⭐ | Expiry notifications | Scheduled emails at 14/7/3/1 days for password expiry (uses PSOs) and account expiry, to the user and optionally their manager or sponsor. | H | M | B+ read-only query plus mail. Dedupe state kept in ProgramData. No write rights. |
| B14 | "Active on all DCs" check | After a change, poll partner DCs for the new pwdLastSet (PWM replica check). | M | M | ⇄ |
| B15 | Intruder and rate-limit dashboard | Lists throttled users, IPs and token destinations; admin can clear; email alerts. | M | M | P plus a broker query |
| B16 | CAPTCHA on public forms | Prefer self-hosted proof-of-work (ALTCHA) over Turnstile or hCaptcha. | M | S | P, privacy-friendly |
| B17 | Email/SMS template editor | Macros (`@User:Email@`-style), per language, preview and test send. | M | M | Templates live in broker policy (the broker sends) |
| B18 | More code delivery channels | Twilio or generic HTTP SMS, ntfy, Gotify, Pushover, Signal, Telegram. | M | M | The broker sends; tokens stored with DPAPI like the mail password |
| B19 ⭐ | Recovery method matrix and unlock-only path | "Any N of" email, SMS, TOTP, questions or passkey per profile. Outcome options: reset, unlock only, or both. | H | M | Broker-owned decisions |
| B20 | Helpdesk-only questions | Questions the helpdesk asks a caller, separate from self-service ones. | M | S | Broker verifies |
| B21 | Enrollment and usage reports | Coverage of recovery email, questions, TOTP and passkeys; resets, registrations and failures per day; CSV export. | H | M | R plus SHIP audit data |
| B22 | Audit forwarding | Syslog (CEF/GELF) and email alerts for chosen events, optionally hash-chained. | M | M | Never includes values or codes |
| B23 ⭐ | Eligibility explainer ("user debug") | For any user: which recovery, password and helpdesk profiles apply, and why they're blocked (protected, outside allowed OUs, no recovery email). | H | S-M | R |
| B24 | Sessions view | Admin lists and revokes sessions; users can sign out everywhere. | M | S | P plus ticket revocation in the broker |
| B25 | Generic OIDC sign-in | Authentik, Keycloak, Authelia or Google, like PWM's OAuth/SSO. | M-H | M | The broker checks JWKS, issuer, audience and nonce and maps a signed claim to the SID. An IdP compromise becomes AD access, so keep it opt-in and off for admins by default. |
| B26 | Registration extras | Several registration profiles (per link/OU), form fields with regex, terms page, invite codes, auto sign-in afterwards. | M | M | B+ limited to each profile's OU |
| B27 | REST API (read-only) | Health, statistics and "is my password expiring". | L-M | M | API keys see aggregates only and can never change AD |
| B28 | Config editor niceties | Search settings, "modified only" view, per-setting notes. | M | S | P |

## C. Beyond PWM

### Security
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C1 ⭐ | Passkeys for sign-in, recovery and step-up | Same broker-issued challenge as the planned per-action confirmation. | H | L | The broker stores public keys by SID and verifies assertions; the portal only relays. Don't reuse `msDS-KeyCredentialLink`. |
| C2 ⭐ | Breached-password check | HIBP k-anonymity range lookup (only a 5-character hash prefix leaves), plus an offline corpus option for DCs without internet. Applies to change, reset and registration. | H | S-M | Enforced in the broker |
| C3 ⭐ | Strength meter | zxcvbn-ts in the browser with a minimum score also checked by the broker; plain-English feedback. | H | S | P plus broker |
| C4 | Fuzzy banned terms and password-filter awareness | Leetspeak/reversed matching like Entra Password Protection. Shows rejection reasons from Lithnet or Entra Password Protection DC filters. | M | S | Broker |
| C5 | Existing-hash audit (weak, duplicate, breached) | Like DSInternals or Specops Password Auditor. | M | L | Needs DCSync rights, so never in the broker. Only as an admin-run one-shot CLI. |
| C6 ⭐ | Security notifications | Email on a new device sign-in, password change or reset, recovery info or MFA change, and admin action on your account. Alerts admins when privileged accounts change. | H | S-M | The broker sends them, so the portal can't suppress them |
| C7 | Step-up rules by network, group or time | For example: MFA required for admins and for sign-ins from outside the LAN. | H | M | Enforced when the broker issues tickets |
| C8 | Risk signals | New device, GeoIP (local database), Tor/VPN, failure bursts. | M | M | The portal's signal can only raise requirements, never lower them |
| C9 | "Security info" page | One page to see, last-used, remove and add every factor (email, phone, questions, TOTP, passkeys). Changes need re-authentication and send a notice. | H | M | Broker |
| C10 | "Wasn't me" link in notifications | Reports to admins and asks the user to change their password. | M | M | Report only; no self-lockout (avoids denial of service) |
| C11 | Canary accounts | Alert on any sign-in or recovery attempt against a decoy account. | L-M | S | Broker |
| C12 ⭐ | Security posture dashboard | PingCastle-lite: krbtgt password age, AS-REP roastable, Kerberoastable admins, unconstrained delegation, MachineAccountQuota, Domain Admin count, LAPS coverage, Recycle Bin off, Protected Users usage. | H | M | R |
| C13 | Break-glass controls | DC command-line and console switches to pause recovery and registration and revoke all sessions. | M | S | Broker CLI |

### Delegation and workflows
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C14 | Helpdesk roles in the UI | Roles map AD groups to UI capabilities and OU scopes; effective permissions are shown. | H | M | U. The UI is a convenience only; AD ACLs (from A42) decide. |
| C15 ⭐ | Self-service groups ("My groups") | Join or leave open groups using AD's "Add/Remove self as member" right; owners in managedBy manage members. | H | M | U, no new privilege |
| C16 | Approval workflows | Group joins, new accounts, profile field changes and app access go to the manager, group owner or a named group; multi-stage, with expiry. | H | L | The approved change runs as the approver via S4U, so the request itself grants no rights |
| C17 | Just-in-time elevation | Time-limited membership in privileged groups using AD PAM member TTL; falls back to scheduled removal. | H | M | U as the approver, with a passkey. Enabling PAM is irreversible, so warn. |
| C18 | Scheduled actions | Disable, enable, move or remove from groups at a set time. | M-H | M | Runs later as the scheduling admin via S4U after re-checking they're still in the admin group. Stored as a signed intent on the DC. |
| C19 | Recovery by manager or trusted contact approval | For users who have lost every factor. | M | M | U as the approver. Don't trust the `manager` attribute alone, since whoever can write it could approve. |

### Lifecycle
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C20 ⭐ | Joiner/Mover/Leaver wizards | Joiner: template plus an invite. Mover: suggested group changes. Leaver: disable, random password, groups saved to `info` then removed, hide from GAL, move to Disabled OU, delete after N days. | H | M | U for each step; each step audited |
| C21 | Stale account cleanup policy | Report, then approve a batch, then disable, move and later delete. | H | M | U as the approving admin |
| C22 | Before-change object snapshots | Keep attributes for N days so you can "restore attributes" even without the Recycle Bin. | M | M | Stored on the DC; secrets excluded |
| C23 | Inline diff and undo | Before/after shown on every edit; undo within N minutes. | H | M | U |

### Reporting and audit
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C24 ⭐ | Reports pack | Admin inventory (transitive membership, last logon, password age), stale and never-logged-on accounts, password not required or never expires, expiring, locked, empty groups, nesting depth. Scheduled email in CSV/XLSX/PDF. | H | M | R. Scheduled runs act as the owner via S4U. |
| C25 | Audit viewer in the portal | Search SHIP's broker events by actor, target and time. Per-object timeline merging those with A39 and optional DC events 5136/4738/4728. | H | M | The broker reads its own event log; admins only; no values |
| C26 | People search extras | vCard or QR download, click-to-call, browse by department. | L-M | S | R |

### Integrations
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C27 | Webhooks and push notifications | ntfy, Gotify, Discord, Slack, Teams or Home Assistant on lockouts, registrations, group changes and approvals. HMAC-signed. | H | M | P. Payloads never contain secrets. |
| C28 | Entra Connect and Cloud Sync awareness | Per object: in sync scope, sourceAnchor, conflict pre-check, last sync. Optional Graph read of provisioning errors. | M-H | M | Graph credential is read-only and can't change AD |
| C29 | Homepage, Homarr and Organizr widgets | Password expiry and pending approvals shown in dashboards. | M | S | P; aggregates only |
| C30 | Prometheus metrics and OpenTelemetry | Standard metrics and tracing endpoints. | M | S | P |
| C31 | SCIM inbound provisioning | Accept users from HR or IdP systems. | L | XL | A SCIM token is a stored credential, so it must be broker-verified and scoped to one OU |
| C32 | SSO companion mode | Integrate with Authentik/Authelia rather than become an IdP. Being a full OIDC IdP would be XL and would need broker-signed tokens. | M | M/XL | Keeps the "portal can't forge" property |
| C33 | Windows sign-in screen "Forgot password" | Credential provider or kiosk link. | M | XL | Needs a client agent |

### UX
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C34 | Command palette (Ctrl+K) | Jump to any object or run actions ("unlock jane"); recent items. | H | M | P/R |
| C35 | Keyboard shortcuts, favorites and pinned objects | Per-admin. | M | S | P |
| C36 | PWA and mobile admin cards | Installable; unlock or reset from a phone; Web Push for approvals. | M | M | P |
| C37 | Accessibility | WCAG 2.2 AA with automated axe checks in CI. | M | M | P |
| C38 | Localization | Per-user language, RTL support, translated email. PWM's translations are Apache-2.0 and reusable with attribution. | M | L | P plus broker templates |
| C39 | Built-in help | Guided tours and explanations ("UPN vs sAM name"). | M | S | P |

### Operations
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C40 | Multiple brokers and HA | Several DCs paired; routes to a healthy broker; per-DC queries (A28, A29, A43). | H | L | Each broker enrolled on its own; decide how session tickets are trusted across brokers |
| C41 ⭐ | Health dashboard | Broker connection and version, clock skew, channel certificate expiry, mail test, policy validation errors, KDS key, LAPS schema, Recycle Bin. | H | M | R |
| C42 | Configuration bundle | Export, import and diff of portal config plus broker policy, no secrets; git-friendly. | M | S-M | Applying policy needs admin proof on the broker |
| C43 | Broker update notice and opt-in pull | The broker fetches only signed releases after admin approval (never pushed by the portal). | M | M | Signature verified by the broker |
| C44 | Two-person rule for risky settings | For example admin recovery or AllowProtectedAccounts; every change audited. | M | M | Broker |
| C45 | Demo and test mode | Fake directory plus Samba AD in CI. | M | M | P |

### Homelab
| # | Idea | What | V | E | Fit / security |
|---|---|---|---|---|---|
| C46 | Household setup wizard | Creates People, Kids, Guests, Service and Disabled OUs, groups, delegations and policies, with a preview. | H | M | U as the admin |
| C47 | Kid accounts | Parent role (delegated reset/unlock on the Kids OU), bedtime logon-hours presets, word-passphrase generator. | H | M | U as the parent through A42 delegation |
| C48 | Schedule-based access | For example, game-server group only after 4pm, via C18. | L-M | M | U |
| C49 | Wi-Fi/RADIUS/NPS helper | After a password change, a "update Wi-Fi on your devices" checklist. Dial-in and NPS group status. Links lockouts to the source device (A29). | H | S | R |
| C50 | "Apps that use your password" | Admin-curated list (Jellyfin LDAP, DSM, Nextcloud, Proxmox, Home Assistant) with sign-in name hints. "Request access" adds the user to the app's group via C15/C16. | M | S | P/U |

**Notes on the starred picks**
- **Already in progress:** groups, computers and OUs (A3, A11, A25) are wave 3 work, so I didn't star them.
- **Cheapest high-value wins:** A5, A27, C2, C3, B23 and B7.
- **Enablers:** A42 (delegation wizard) and the shared "run later as the approver via S4U" pattern. Together they make helpdesk roles, approvals, just-in-time elevation and scheduled actions possible without new broker privileges.
- **Main least-privilege trap:** anything that reads other DCs (accurate last logon, lockout source, replication). S4U tokens don't work off the DC they were issued on, so either run brokers per DC or allow-list non-confidential reads for the broker.
