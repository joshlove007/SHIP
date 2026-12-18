# Installing the SHIP broker

The broker is a small Windows service that runs on a domain controller. It connects **out** to the SHIP portal, so the DC
needs no inbound firewall rule. It runs as `LocalSystem` because it performs directory changes on behalf of signed-in users
(see [architecture.md](architecture.md)).

Installing it is one command, pasted into PowerShell on the DC. (A later version may offer to do that for you over WinRM.)

## 1. Make the channel port reachable from the DC

The portal listens for the broker on container port `8443` (TLS). Map it to a host port that the DC can reach on your LAN,
and **don't** publish it through your reverse proxy:

```yaml
    ports:
      - "8091:8080"   # website, behind the reverse proxy
      - "8443:8443"   # broker channel, LAN only
```

The portal answers only `/broker/channel` on this port, and only to clients presenting a certificate.

## 2. Install and pair the broker

1. Open `https://<your SHIP site>/setup` and enter the setup code from the container log (`docker logs ship`).
2. Enter the address the DC uses to reach the channel port, for example `wss://192.168.1.10:8443/broker/channel`, and
   create the pairing command.
3. On the DC, open PowerShell with **Run as administrator** (the built-in Windows PowerShell 5.1 is fine, so is
   PowerShell 7) and paste the command. It looks like this, all on one line:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $s = Invoke-RestMethod 'https://github.com/joshlove007/SHIP/releases/download/v1.2.3/install-broker.ps1'; if ((Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($s)))).Hash -ne '<hash of install-broker.ps1>') { throw '...' }; & ([scriptblock]::Create($s)) -Version '1.2.3' -Sha256 '<hash of ship-broker.exe>' -Token 'SHIP1.eyJ1cmwiOi...'
```

The setup page shows **Connected** with the DC's name within a few seconds, and the command ends with
*Done. SHIP broker 1.2.3 is running and connected to the SHIP portal.*

Before you paste it, check that it downloads from `github.com/joshlove007/SHIP`: you're about to run it as an administrator
on a domain controller. Each portal image knows the broker release it was built with, and the command is pinned to it:

- It downloads `install-broker.ps1` from that release and refuses to run it unless its SHA-256 is the one baked into the
  portal image.
- The script downloads `ship-broker.exe` for that version over HTTPS and refuses to install it unless its SHA-256 matches
  `-Sha256` (also baked into the image). If the GitHub CLI (`gh`) is installed and signed in, it also verifies the file's
  [attestation](#checking-a-release-yourself).
- It installs the broker to `C:\Program Files\SHIP Broker` (only SYSTEM and Administrators can change that folder),
  creates the *SHIP Broker* service (automatic with delayed start, restarted 5, 30 and 60 seconds after a failure), pairs
  it with `-Token`, starts it and waits until it has connected (event 2001).
- It never prints the token, and running it again is safe. Add `-WhatIf` to the end to see what it would do without
  changing anything.

If the DC can't reach github.com, download `ship-broker.exe` and `install-broker.ps1` from the release page elsewhere, copy
them to the DC and run the script from the folder with them, using the version, hash and token from the setup page's
command:

```powershell
.\install-broker.ps1 -Source .\ship-broker.exe -Version 1.2.3 -Sha256 <hash of ship-broker.exe> -Token SHIP1.eyJ1cmwiOi...
```

What pairing does:

- creates a key pair in the DC's machine key store, marked non-exportable, with a self-signed certificate
  (`LocalMachine\My`, friendly name *SHIP Broker channel*);
- connects to the portal, checks the portal's certificate against the fingerprint in the command, and presents the one-time
  code, after which the portal pins the broker's certificate;
- saves the portal address and fingerprint (nothing secret) to `C:\ProgramData\SHIP Broker\broker.json`.

Sign-in, password changes and viewing your own profile work as soon as the broker is paired. Everything else is set up in
the policy below.

### Checking a release yourself

Every release lists the SHA-256 of its files in `SHA256SUMS`, and GitHub keeps a signed record (an artifact attestation)
of which workflow built them from which tag. To check a downloaded file with the [GitHub CLI](https://cli.github.com/):

```powershell
Get-FileHash .\ship-broker.exe
gh attestation verify ship-broker.exe -R joshlove007/SHIP
```

The install script runs a stricter version of that check when `gh` is available: the file must have been built by
`.github/workflows/release.yml` from the tag of the version you asked for. If `gh` can't reach GitHub from the DC, add
`-SkipAttestation`; the SHA-256 check still applies. The broker isn't Authenticode-signed yet (SHIP has no code-signing
certificate), so Windows shows no publisher for it.

### Installing by hand

The setup page shows these steps too, under *Show manual steps*. It shows only these when the portal wasn't built from a
release (a development or CI build), because then it doesn't know which broker belongs to it.

1. Download `ship-broker.exe` from the [release](https://github.com/joshlove007/SHIP/releases) that matches your portal
   image and check `Get-FileHash .\ship-broker.exe` against its `SHA256SUMS`. For a development build, use the
   `ship-broker-win-x64` artifact of the latest successful
   [CI run for `main`](https://github.com/joshlove007/SHIP/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush).
   Never install a broker built from a pull request or a fork: it runs as `LocalSystem` on your domain controller.
2. Install the service from an elevated PowerShell window in the folder with the download:

   ```powershell
   $dir = "$env:ProgramFiles\SHIP Broker"
   New-Item -ItemType Directory -Path $dir -Force | Out-Null
   Copy-Item .\ship-broker.exe $dir -Force
   New-Service -Name 'SHIP Broker' -BinaryPathName "`"$dir\ship-broker.exe`"" -DisplayName 'SHIP Broker' `
       -Description 'Performs directory changes for the SHIP portal after verifying the requester.' -StartupType Automatic
   sc.exe config 'SHIP Broker' start= delayed-auto | Out-Null
   sc.exe failure 'SHIP Broker' reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null
   ```

3. Pair it with the command from the setup page and start it:

   ```powershell
   & "$env:ProgramFiles\SHIP Broker\ship-broker.exe" enroll SHIP1.eyJ1cmwiOi...
   Start-Service 'SHIP Broker'
   ```

## 3. Upgrading

The broker reports its version to the portal. When it isn't the version the portal image was released with, the broker
status on the setup page and the directory admin console say **Broker update available** and show the same kind of
command without a token. Paste it into PowerShell (**Run as administrator**) on the DC. It stops the service, replaces
`ship-broker.exe` (keeping the old one as `ship-broker.exe.previous`), starts it again and waits until it has reconnected.
The pairing, `policy.json` and the mail password stay as they are.

So the usual order is: update the portal container, then paste the update command on the DC. To go back, stop the service,
rename `ship-broker.exe.previous` to `ship-broker.exe` and start it again.

## 4. Uninstalling

Download `install-broker.ps1` from any [release](https://github.com/joshlove007/SHIP/releases) and run it on the DC from
PowerShell opened with **Run as administrator**:

```powershell
.\install-broker.ps1 -Uninstall
```

It stops and deletes the service, removes the *SHIP Broker channel* certificate and its key from `LocalMachine\My`, and
deletes `C:\Program Files\SHIP Broker`. It keeps `C:\ProgramData\SHIP Broker` (`policy.json` and the mail password) for a
later reinstall; add `-RemoveData` to delete that too. A reinstalled broker has to be paired again. To pair a different
broker with the portal, delete `broker.json` from the portal's config folder and restart the container.
## 5. Policy (`policy.json`)

What the broker lets people do is decided on the DC, in `C:\ProgramData\SHIP Broker\policy.json`, next to `broker.json`.
Only SYSTEM and Administrators can change that folder, so edit the file from an elevated editor (create it if it doesn't
exist yet). The broker reads it at startup: restart the service after a change (`Restart-Service 'SHIP Broker'`).

A few rules apply to every section:

- The file and every section in it are optional. Anything you leave out keeps its default, and the optional features
  (registration, recovery, the admin console) stay off until you turn them on.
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
| **3000s** | | **Service** (3100s: the installer) |
| 3001 | Error | The settings folder could be changed by other users, so its contents were discarded. Pair again |
| 3002 | Warning | Not paired with a portal yet |
| 3003 | Error | The broker's certificate is missing from `LocalMachine\My`. Pair again |
| 3004 | Warning | Couldn't reach the portal; retrying |
| 3005 | Information | The portal closed the connection; reconnecting |
| 3101 | Information | `install-broker.ps1` installed the broker, with the version and who ran it |
| 3102 | Information | `install-broker.ps1` upgraded the broker, with both versions and who ran it |
| 3103 | Warning | `install-broker.ps1` refused a `ship-broker.exe` whose SHA-256 didn't match, with both hashes |
| 3104 | Warning | `install-broker.ps1` refused a `ship-broker.exe` whose GitHub attestation didn't verify |
| 3105 | Information | `install-broker.ps1` uninstalled the broker, and whether its settings were kept |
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

Event 1003 (sign-in throttled) is no longer written; throttling shows up as 1002.

## 8. Troubleshooting

- **install-broker.ps1 is not the one this SHIP portal expects** or **ship-broker.exe doesn't match the expected SHA-256**:
  nothing was installed. Either something between the DC and GitHub changed the download, or the release files were
  replaced after your portal image was built. Try again; if it keeps happening, compare with `SHA256SUMS` and the
  attestation on the release page before installing anything.
- **The GitHub attestation didn't verify**: `gh` on the DC couldn't confirm the file was built by SHIP's release workflow.
  If `gh` simply can't reach GitHub from the DC, run the command again with `-SkipAttestation` added.
- **Couldn't download**: the DC can't reach github.com over HTTPS. Use the offline install in [section 2](#2-install-and-pair-the-broker).
- **Installed and running, but hasn't connected**: the installer shows the broker's latest warning (usually event 3004).
  Check the channel address and that the DC can reach the portal's channel port.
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