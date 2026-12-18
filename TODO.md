# SHIP to-do

The running plan: what's done, what's in flight, and what's next. Goal: replace PWM and LAM, cover the vast majority of
what admins do in Active Directory Users and Computers (ADUC), and go beyond both. Check items off as they land on `main`.

Legend: **[x]** done (merged) · **[~]** built, in review or not merged yet · **[ ]** to do

## Foundations

- [x] Broker channel: pinned mutual TLS, pairing with a one-time setup code, replay guard, port isolation (#2)
- [x] Sign-in with an AD password through the broker, session tickets, My profile (#4)
- [x] Change password with the domain's live rules (#6)
- [x] Broker foundation: one class per operation, shared checks, policy.json (#11)
- [x] Repo setup: PR-only main, Copilot review, owner approval, Dependabot, secret scanning, Docker Hub publishing
- [x] Release tag ruleset (v* admins only) and immutable releases
- [ ] Process: every PR goes through the local review loop (review, fix, repeat until clean) before it's pushed

## Wave 1 (PR #18, in the local review loop)

- [~] Self-registration into a configured OU, generated first.last names, approval option, hourly limits
- [~] Forgotten password by emailed code (broker sends mail; admins excluded unless a recovery profile allows it)
- [~] Profile editing: recovery email, mobile phone, photo (crop/zoom)
- [~] Directory admin console, users: search, details, reset password, unlock, enable/disable
- [~] One consistent UI (page header, password checklist, wording, dates), signed-out landing on sign-in
- [~] Strict policy.json reader that fails closed on anything malformed

## Wave 2 (PRs #13 to #17, built; review loop then push after wave 1)

- [~] Settings area generated from policy, live reload, audit, branding, unpair (#16)
- [~] SMTP password write-only and bound to the server it was entered for (#16)
- [~] Security questions (reads PWM's pwmResponseSet) and recovery profiles, admins included when configured (#17)
- [~] People search with org chart and photos, run as the signed-in user (#13)
- [~] Sign in with Microsoft Entra ID, validated by the broker, SID mapping (#14)
- [~] Signed releases and a one-paste broker installer, upgrade and uninstall (#15)

## Wave 3 (starting from the combined wave 2 base)

- [ ] Directory admin: Groups, Computers and OUs (membership, create, move, rename, delete)
- [ ] Authenticator app (TOTP) for sign-in and as a recovery method (optionally reading/writing pwmOtpSecret)
- [ ] Import from PWM: question pool, profile/registration fields, branding from PwmConfiguration.xml
- [ ] Verify a new recovery email or phone number with a code before saving it (registration and profile)
- [ ] Direct LDAP mode (service account from a Docker secret; AD, Samba, OpenLDAP) as an alternative to the broker
- [ ] "Install the broker for me" over WinRM from the setup page (admin credentials held in memory for that one install)

## ADUC replacement

- [ ] **All attributes view and editor** for any object (like ADUC's Attribute Editor): every attribute, including empty
      ones from the schema, syntax-aware display and editing (multi-valued, DNs with pickers, GUIDs, SIDs, timestamps,
      integers, binary as hex/base64, userAccountControl and other flags decoded), filter box, show only set values,
      copy value, history of changes made through SHIP. Edits run as the signed-in admin, so AD's own permissions decide.
- [ ] Ideas from the research agent to be curated here (ADUC/ADAC parity)

## PWM parity and beyond

- [ ] Ideas from the research agent to be curated here

## Live tests owed on the DC

Code that can't run in CI and needs a check on WIN25VM01 before or right after release:

- [ ] Registration create/password/enable/delete, name collisions with other UPN suffixes
- [ ] Recovery reset with password history, unlock, notice mail; questions read from pwmResponseSet; ship1 format write
- [ ] Profile writes as the user (S4U) with broker fallback; photo upload
- [ ] Admin console: reset with 0000052D rejections, must-change on a never-expires account, atomic enable/disable
- [ ] Settings: policy.json write keeps its ACL, file watcher, OU/group/attribute pickers, SMTP fingerprint file
- [ ] People search as the user; Entra sign-in end to end with the real tenant
- [ ] One-paste installer, upgrade, uninstall from a real release
- [ ] uPNSuffixes read from CN=Partitions; UPN-wins tie-break

## Follow-ups

- [ ] Issue #5: circuit idle test, ranged memberOf
- [ ] Issue #12: retire PWM (confidential flag on pwm* attributes, remove pwm account and container, rotate noreply)
- [ ] Re-enter the SMTP password on the demo broker after Settings lands (new endpoint binding)
- [ ] Tear down the live demo on WIN25VM01 when Josh is done
- [ ] Offer the Renew-Certificate.ps1 fix (re-apply MailPlus package certificate assignments)
