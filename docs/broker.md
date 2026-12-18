# Installing the SHIP broker

The broker is a small Windows service that runs on a domain controller. It connects **out** to the SHIP portal, so the DC
needs no inbound firewall rule. It runs as `LocalSystem` because it performs directory changes on behalf of signed-in users
(see [architecture.md](architecture.md)).

> The setup wizard will soon do all of this for you over WinRM. Until then, install it by hand as below.

## 1. Make the channel port reachable from the DC

The portal listens for the broker on container port `8443` (TLS). Map it to a host port that the DC can reach on your LAN,
and **don't** publish it through your reverse proxy:

```yaml
    ports:
      - "8091:8080"   # website, behind the reverse proxy
      - "8443:8443"   # broker channel, LAN only
```

The portal answers only `/broker/channel` on this port, and only to clients presenting a certificate.

## 2. Get the broker

Open the [CI runs for pushes to `main`](https://github.com/joshlove007/SHIP/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush),
pick the latest successful one, and download the `ship-broker-win-x64` artifact. Only `main` pushes publish it, so it's always
reviewed, merged code. Never install a broker built from a pull request or a fork: it runs as `LocalSystem` on your domain
controller. Signed releases will replace this step.

## 3. Install the service (elevated PowerShell on the DC)

```powershell
$dir = "$env:ProgramFiles\SHIP Broker"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Copy-Item .\ship-broker.exe $dir -Force
New-Service -Name 'SHIP Broker' -BinaryPathName "`"$dir\ship-broker.exe`"" -DisplayName 'SHIP Broker' `
    -Description 'Performs directory changes for the SHIP portal after verifying the requester.' -StartupType Automatic
sc.exe failure 'SHIP Broker' reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null
```

## 4. Pair it with the portal

1. Open `https://<your SHIP site>/setup` and enter the setup code from the container log (`docker logs ship`).
2. Enter the address the DC uses to reach the channel port, for example `wss://192.168.1.10:8443/broker/channel`, and
   create the pairing command.
3. Run the command in the elevated PowerShell window, then start the service:

```powershell
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" enroll SHIP1.eyJ1cmwiOi...
Start-Service 'SHIP Broker'
```

The setup page shows **Connected** with the DC's name within a few seconds.

What pairing does:

- creates a key pair in the DC's machine key store, marked non-exportable, with a self-signed certificate
  (`LocalMachine\My`, friendly name *SHIP Broker channel*);
- connects to the portal, checks the portal's certificate against the fingerprint in the command, and presents the one-time
  code, after which the portal pins the broker's certificate;
- saves the portal address and fingerprint (nothing secret) to `C:\ProgramData\SHIP Broker\broker.json`.

Sign-in, password changes and viewing your own profile work as soon as the broker is paired. Everything else is set up in
the policy below.

## 5. Policy (`policy.json`)

What the broker lets people do is decided on the DC, in `C:\ProgramData\SHIP Broker\policy.json`, next to `broker.json`.
Only SYSTEM and Administrators can change that folder, so edit the file from an elevated editor (create it if it doesn't
exist yet). The broker reads it at startup: restart the service after a change (`Restart-Service 'SHIP Broker'`).

A few rules apply to every section:

- The file and every section in it are optional. Anything you leave out keeps its default, and the optional features
  (registration, recovery, the admin console, people search) stay off until you turn them on.
- A list you set replaces the default list completely, and `[]` means an empty list. Write lists as JSON arrays: a plain
  string where a list belongs is refused rather than guessed at.
- If a setting can't be read (for example `"Enabled": "yes"`), requests that need that section fail, and event 2006 in the
  Application log names the setting.

Here is a complete example with every section. Copy the parts you need:

```json
{
  "Registration": {
    "Enabled": true,
    "CreateIn": "OU=Registered,DC=example,DC=com",
    "UpnSuffix": "example.com",
    "RequireApproval": false,
    "MaxPerHour": 10
  },
  "Recovery": {
    "Enabled": true,
    "AllowedOus": [ "OU=People,DC=example,DC=com" ],
    "UnlockOnReset": true,
    "NotifyOnReset": true
  },
  "Mail": {
    "Host": "mail.example.com",
    "Port": 587,
    "Security": "StartTls",
    "From": "ship@example.com",
    "FromName": "SHIP",
    "Username": "ship@example.com"
  },
  "Profile": {
    "EditableAttributes": [ "otherMailbox", "mobile" ],
    "PhotoEnabled": true,
    "BrokerWritableAttributes": [ "otherMailbox", "mobile", "jpegPhoto", "thumbnailPhoto" ]
  },
  "Admin": {
    "Group": "SHIP Admins",
    "ProtectedActionMaxSignInAge": "00:15:00",
    "AllowProtectedAccounts": true
  },
  "People": {
    "Enabled": true,
    "SearchBases": [ "OU=People,DC=example,DC=com" ],
    "ExcludeGroups": [ "Service Accounts" ],
    "ResultFields": [
      { "Attribute": "title", "Label": "Job title" },
      { "Attribute": "mail", "Label": "Email" }
    ]
  }
}
```

### Registration: people create their own accounts

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns self-registration on. It also needs `CreateIn` and `UpnSuffix` |
| `CreateIn` | none | Distinguished name of the OU new accounts are created in. Create that OU first; nothing else in the directory is touched |
| `UpnSuffix` | none | The domain part of new logins and email addresses (`first.last@example.com`) |
| `RequireApproval` | `false` | Leaves new accounts disabled, with the description *Pending approval (SHIP self-registration)*, until you enable them in ADUC |
| `MaxPerHour` | `10` | New accounts for everyone together per hour. The portal also limits attempts per visitor |

- `UpnSuffix` doesn't have to be the AD domain's DNS name; if it isn't, list it as an alternative UPN suffix in *Active
  Directory Domains and Trusts* so ADUC offers it too.
- The broker generates every name itself (`first.last`, up to 20 characters for the pre-Windows 2000 name, with a number
  added when it's taken). Registrants only enter their details and a password, and the domain's password policy applies.
- Accounts are created with the broker's own rights (LocalSystem on the DC). Events 4001 to 4007 record every registration
  and refusal.

### Recovery: forgotten passwords

Users enter their username, the broker emails an 8-digit code to the account's recovery email (the `otherMailbox`
attribute), and after entering it they choose a new password.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns password recovery on. It also needs [mail](#mail-sending-codes-and-notices) |
| `AllowedOus` | `[]` (the whole domain) | Distinguished names of the OUs whose users may reset a forgotten password, sub-OUs included |
| `UnlockOnReset` | `true` | Clears a lockout when the password is reset |
| `NotifyOnReset` | `true` | Emails the recovery address after a reset, so the owner notices a reset they didn't make |

Set a user's recovery email in ADUC (Attribute Editor, `otherMailbox`) or with PowerShell:

```powershell
Set-ADUser jane.doe -Add @{ otherMailbox = 'jane@personal.example' }
```

How it's protected:

- **No account discovery.** Asking for a code always gets the same answer after the same time, whether or not the account
  exists, may use recovery or has a recovery email. The address is never shown, not even masked.
- **Who can never use it:** disabled accounts, the built-in Administrator, Guest and krbtgt, any account with
  `adminCount=1`, members (direct or nested) of Administrators, Domain Admins, Enterprise Admins, Schema Admins, Account,
  Server, Print and Backup Operators, Replicator, Key Admins, Enterprise Key Admins, Group Policy Creator Owners and the
  domain controller groups, and anyone outside `AllowedOus`. This is checked again right before the reset.
- **Codes:** 8 digits, valid 15 minutes, 5 wrong tries, one active code per account (a new request replaces it, at most once
  a minute). Codes only exist in the broker's memory, as keyed hashes. Restarting the broker cancels them.
- **Reset:** a correct code gives the portal a reset token that works once, for 10 minutes, only in the browser session that
  entered the code and only for that account. Each account also gets at most 10 recovery attempts per 15 minutes, and each
  visitor 10 per 5 minutes on the portal; setting the new password also counts against the portal's per-visitor limit for
  password attempts (shared with sign-in and password changes).
- The broker sets the password with its own rights (over a signed and sealed LDAP connection), and the domain's length,
  complexity and history rules apply.

### Mail: sending codes and notices

The broker sends mail itself (one-time codes, notices), so the portal never sees a code. Use a dedicated, low-privilege
mailbox for it, for example a MailPlus account on a Synology NAS that can only send. Features that need mail tell the user
to contact an administrator until `Host` and `From` are set (and, with a `Username`, the [password is stored](#6-mail-password)).

| Setting | Default | Meaning |
|---|---|---|
| `Host` | none | The SMTP server, for example `mail.example.com`. Use the name on its certificate |
| `Port` | `587`, `465` or `25` | Follows `Security`: 587 for `StartTls`, 465 for `SslOnConnect`, 25 for `None` |
| `Security` | `StartTls` | `StartTls` upgrades a plain connection and refuses servers that don't offer it. `SslOnConnect` uses TLS from the start. `None` means no encryption, and is only used if you set it explicitly |
| `From` | none | The sender address |
| `FromName` | the name in `From`, or `SHIP` | The sender's display name |
| `Username` | none | The SMTP sign-in. Leave it out for a relay that doesn't need one |

The mail server's certificate is always validated (trusted chain, matching host name, not revoked); there is no switch to
turn that off. A few things worth knowing:

- **SHIP never pins the mail server's certificate or an intermediate.** MailKit validates the full chain against the
  Windows trust store on the DC, so certificate renewals and Let's Encrypt intermediate rotations (for example E7 to YE2)
  don't need any change in SHIP. Please don't try to pin one: it would only break on the next rotation.
- **Revocation is checked by default.** Let's Encrypt certificates now only publish CRLs (there is no OCSP any more), so the
  DC needs outbound HTTP to the CA's CRL host (for Let's Encrypt, `*.lencr.org`). Without it, `ship-broker mail test` fails
  with a chain or revocation error.

### Profile: what users may change on their own entry

| Setting | Default | Meaning |
|---|---|---|
| `EditableAttributes` | `[ "otherMailbox", "mobile" ]` | Details users may edit on their own account. SHIP knows how to check `otherMailbox` (password reset email) and `mobile`; other names are ignored. `[]` turns editing off |
| `PhotoEnabled` | `true` | Lets users set and remove their own photo (`jpegPhoto`, plus a 96x96 `thumbnailPhoto`) |
| `BrokerWritableAttributes` | `[ "otherMailbox", "mobile", "jpegPhoto", "thumbnailPhoto" ]` | Attributes the broker may write with its own rights when AD doesn't let the user write them. `[]` means users can only change what AD already lets them change |

Changes are always made as the signed-in user first, so AD's own permissions apply. Only when AD says the user may not
write an attribute, and it's on `BrokerWritableAttributes`, does the broker write it with its own rights, and only on that
user's own account. Events in the 5000 range record who changed which attributes (never the values).

### Admin: the directory admin console

The console is off until you name the AD group whose members may use it.

| Setting | Default | Meaning |
|---|---|---|
| `Group` | none (console off) | sAMAccountName or distinguished name of the group. Nested membership counts |
| `ProtectedActionMaxSignInAge` | `00:15:00` | Password resets, and any change to a protected account (`adminCount=1`), need a sign-in at most this old. Older sessions are sent back through sign-in first |
| `AllowProtectedAccounts` | `true` | Set to `false` to refuse every change to protected accounts (members of groups like Domain Admins) from the console |

Being in the group only opens the console. Every search, read and change runs as the signed-in admin, so each admin can do
exactly what Active Directory lets them do in ADUC. SHIP never changes `krbtgt`. Events in the 7000 range record every
change and refusal.

### People: finding colleagues

Signed-in users search the directory by name, email address, job title and so on, and open a card with the person's
details, photo, manager chain and direct reports. It replaces PWM's People Search.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns people search on for every signed-in user |
| `SearchBases` | `[]` (the whole domain) | Distinguished names of the OUs to search, sub-OUs included. People outside them are never shown, not even as someone's manager |
| `ExcludeDisabled` | `true` | Leaves out disabled accounts |
| `ExcludeGroups` | `[]` | Groups (sAMAccountName or distinguished name) whose members never appear, nested membership included, for example service accounts. If one can't be found, searches are refused (event 9004) rather than show its members |
| `ExcludeOus` | `[]` | Distinguished names of OUs whose accounts never appear, sub-OUs included |
| `SearchAttributes` | `displayName`, `givenName`, `sn`, `mail`, `sAMAccountName`, `title`, `department`, `telephoneNumber`, `mobile` | Attributes the search box matches, anywhere in the value. Every word typed has to match one of them |
| `MinQueryLength` | `2` | The fewest characters a search needs (in its longest word), so nobody lists the whole directory |
| `MaxResults` | `100` | The most matches a search returns; broader searches ask people to type more |
| `ResultFields` | job title, department, email, phone | What each search result shows under the name, in order, as `{ "Attribute": "title", "Label": "Job title" }` |
| `DetailFields` | job title, department, company, office, email, phone, mobile phone | What a person's card shows, in order, written the same way |
| `ShowPhotos` | `true` | Shows photos: `thumbnailPhoto` in lists and `jpegPhoto` on cards, falling back to the other one. Without a photo, people show their initials |
| `ShowOrgChart` | `true` | Shows each person's manager chain up to the top (from `manager`) and their direct reports |

What people can and can't see:

- **Active Directory decides first.** Every search, card and photo is read as the signed-in user (S4U), never with the
  broker's own rights. If a user can't read an attribute or an account in ADUC, SHIP doesn't show it either. The settings
  above only narrow that further.
- **Only listed attributes leave the broker.** The broker reads the name (`displayName`, or the object's own name) and the
  attributes in `ResultFields` and `DetailFields`, and nothing else is ever sent to the portal. Group memberships are never
  shown. Email addresses (`mail`) become email links and phone numbers (`telephoneNumber`, `mobile`, `homePhone`, `ipPhone`
  and the like) call links.
- **The search text stays out of filters and logs.** Searches only match the attributes in `SearchAttributes`, and the
  text is escaped, so `*` and brackets are just characters. The built-in Administrator, Guest and krbtgt accounts never
  appear. The Application log records whose card someone opened (by objectGUID), never what they typed or any attribute
  values. Searches themselves are only logged at Debug level (who searched and how many people they found), because the
  search box runs one as people type.
- Excluding a group relies on users being able to read `memberOf`, which Authenticated Users can by default. Photos are
  only sent to the signed-in user who asked, and the browser is told not to keep them.
## 6. Mail password

The SMTP password is **not** in `policy.json`. Store it from an elevated PowerShell window on the DC, then send a test
message:

```powershell
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" mail set-password
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" mail test you@example.com
```

`set-password` asks for the password twice without showing it, encrypts it with DPAPI for this machine (plus SHIP's own
entropy) and saves it as `mail-password.bin` in `C:\ProgramData\SHIP Broker`, readable only by SYSTEM and Administrators.
The service picks up a new password on its next message; no restart needed. To remove it, delete that file. `mail test`
sends a test message with the current `Mail` settings and prints the server's error if it fails.

## 7. Event IDs

The broker writes to the Windows **Application** event log, source *SHIP Broker*. Each feature has its own range. Messages
name accounts, attributes and outcomes; they never contain passwords, codes, tokens or attribute values.

| ID | Level | Meaning |
|---|---|---|
| **1000s** | | **Sign-in and passwords** |
| 1001 | Information | Signed in with a password |
| 1002 | Warning | Sign-in refused, with the reason (wrong password, unknown or disallowed account, throttled, password must be changed) |
| 1004 | Warning | Windows refused the sign-in for a reason other than a wrong password (disabled, locked out, logon hours), with the Windows error |
| 1005 | Information | Password changed by its owner |
| 1006 | Warning | Password change refused, with the reason |
| 1007 | Warning | Windows refused the password change with an unexpected error |
| **2000s** | | **Channel to the portal** |
| 2001 | Information | Connected to the portal |
| 2002 | Warning | The portal stopped reading answers; the connection was dropped |
| 2003 | Warning | Too many requests in progress; one was refused |
| 2004 | Warning | Unexpected message from the portal, ignored |
| 2005 | Warning | Request rejected because it was expired or replayed |
| 2006 | Error | A request failed with an error, including the exception (also when a `policy.json` setting can't be read) |
| **3000s** | | **Service** |
| 3001 | Error | The settings folder could be changed by other users, so its contents were discarded. Pair again |
| 3002 | Warning | Not paired with a portal yet |
| 3003 | Error | The broker's certificate is missing from `LocalMachine\My`. Pair again |
| 3004 | Warning | Couldn't reach the portal; retrying |
| 3005 | Information | The portal closed the connection; reconnecting |
| **4000s** | | **Self-registration** |
| 4001 | Information | Account created (enabled, or disabled until approved) |
| 4002 | Warning | Registration refused, with the reason (turned off, invalid fields, hourly limit, no free name) |
| 4003 | Warning | The domain rejected the password; the new account was removed |
| 4004 | Error | Creating the account failed |
| 4005 | Error | A step after creating the account failed; the account is being removed |
| 4006 | Critical | A half-created account couldn't be removed. Delete it by hand |
| 4007 | Error | Registration is enabled but its settings can't be used, with what's wrong |
| **5000s** | | **Profile editing** |
| 5001 | Information | A user changed their own attributes |
| 5002 | Information | The broker wrote attributes with its own rights (`BrokerWritableAttributes`) |
| 5003 | Warning | A profile change was refused, with the reason |
| 5004 | Warning | A profile update named an attribute that isn't editable |
| 5005 | Warning | A photo upload was refused, with the reason |
| 5006 | Warning | Active Directory refused a profile change, with its result code |
| **6000s** | | **Forgotten passwords** |
| 6001 | Information | Recovery code sent |
| 6002 | Warning | No code sent, with the reason (for example "protected (administrative) account") |
| 6003 | Error | Sending the code failed (the mail server refused) |
| 6004 | Information | Code verified |
| 6005 | Warning | Code refused |
| 6006 | Information | Password reset through recovery |
| 6007 | Warning | Reset refused, with the reason |
| 6008 | Warning | Recovery is turned off or mail isn't configured |
| 6009 | Error | Sending the reset notice failed |
| 6010 | Error | The password was reset, but unlocking the account failed |
| 6011 | Warning | Active Directory refused the new password, with its result code |
| **7000s** | | **Directory admin console** |
| 7001 | Information | An admin's change succeeded |
| 7002 | Warning | An admin's change was refused, with the reason (for example krbtgt, a protected account, an old sign-in, or Active Directory said no) |
| 7003 | Warning | Someone who isn't an admin (or with the console off) tried to use the console |
| 7004 | Warning | A password reset only partly applied (must change or unlock failed) |
| 7005 | Warning | Active Directory refused an admin's change, with its result code |
| 7006 | Warning | The admin group from `policy.json` wasn't found |
| **9000s** | | **People search** |
| 9001 | Debug | Someone searched for people, with how many they found (never the search text). Not written to the Application log, which only gets Information and above |
| 9002 | Information | Someone opened a person's card, naming the person by objectGUID |
| 9003 | Warning | A people request was refused because people search is turned off |
| 9004 | Warning | A group in `ExcludeGroups` wasn't found (or the user can't read it), so the search was refused |
| 9005 | Warning | A `SearchBases` entry wasn't found or the user can't read it; it was skipped |
Event 1003 (sign-in throttled) is no longer written; throttling shows up as 1002.

## 8. Troubleshooting

- **Pairing failed: ... 403**: the command was already used, is older than 30 minutes, or a newer one was created. Create
  a new one on the setup page.
- **The remote certificate is invalid**: the address reaches something other than this SHIP portal (or a different
  container instance). Check the host and port.
- **A feature stays off after editing `policy.json`**: restart the service, then look for event 2006 (a setting that can't
  be read) or 4007 (registration settings that can't be used).
- **mail test fails with a certificate error**: `Host` must match a name on the mail server's certificate, and the DC must
  trust its issuer.
- **mail test fails with a chain or revocation error**: the DC can't download the CA's revocation list. Allow outbound HTTP
  from the DC to the CA's CRL host (for Let's Encrypt, `*.lencr.org`). Don't pin certificates to work around it.
- **Users say they never got a code**: look for event 6002 (why no code was sent) or 6003 (the mail server refused).
- To pair with a different portal, run `enroll` again with a new command. To pair a different broker with the portal,
  delete `broker.json` from the portal's config folder and restart the container (an admin option in the UI will replace this).