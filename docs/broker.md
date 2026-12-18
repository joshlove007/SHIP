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

## 5. Optional: let people create their own accounts

Self-registration is off until you turn it on in `C:\ProgramData\SHIP Broker\policy.json` (create the file if it doesn't
exist, then restart the service):

```json
{
  "Registration": {
    "Enabled": true,
    "CreateIn": "OU=Registered,DC=example,DC=com",
    "UpnSuffix": "example.com",
    "RequireApproval": false,
    "MaxPerHour": 10
## 5. Policy (`policy.json`)

Settings an admin controls on the DC live in `C:\ProgramData\SHIP Broker\policy.json`, next to `broker.json`. Only SYSTEM
and Administrators can change that folder, so edit the file from an elevated editor. The broker reads it at startup:
restart the service after a change (`Restart-Service 'SHIP Broker'`). Each feature has its own section; anything you leave
out keeps its default. A complete example for mail and password recovery:

```json
{
  "Mail": {
    "Host": "mail.josh-nas.com",
    "Port": 587,
    "Security": "StartTls",
    "From": "ship@josh-nas.com",
    "FromName": "SHIP",
    "Username": "ship@josh-nas.com"
  },
  "Recovery": {
    "Enabled": true,
    "AllowedOus": [ "OU=People,DC=example,DC=com" ],
    "UnlockOnReset": true,
    "NotifyOnReset": true
## Policy

What the broker lets people do is set on the DC in `C:\ProgramData\SHIP Broker\policy.json` (same locked-down folder as
`broker.json`). The file is optional; anything left out uses the defaults. Restart the service after changing it.

### Profile editing

```json
{
  "Profile": {
    "EditableAttributes": [ "otherMailbox", "mobile" ],
    "PhotoEnabled": true,
    "BrokerWritableAttributes": [ "otherMailbox", "mobile", "jpegPhoto", "thumbnailPhoto" ]
## Turn on the directory admin console

The admin console is off until you name the AD group whose members may use it. Create
`C:\ProgramData\SHIP Broker\policy.json` (or add to it) and restart the service:

```json
{
  "Admin": {
    "Group": "SHIP Admins",
    "ProtectedActionMaxSignInAge": "00:15:00",
    "AllowProtectedAccounts": true
  }
}
```

- `CreateIn` is the only place new accounts go. Create that OU first; nothing else in the directory is touched.
- `UpnSuffix` is the domain part of new logins and email addresses (`first.last@example.com`). It doesn't have to be the AD
  domain's DNS name; if it isn't, list it as an alternative UPN suffix in *Active Directory Domains and Trusts* so ADUC
  offers it too.
- The broker generates every name itself (`first.last`, up to 20 characters for the pre-Windows 2000 name, with a number
  added when it's taken). Registrants only enter their details and a password, and the domain's password policy applies.
- With `RequireApproval` the account is created disabled with the description *Pending approval (SHIP self-registration)*;
  enable it in ADUC to approve it.
- `MaxPerHour` caps new accounts for everyone together; the portal also limits attempts per visitor.
- Accounts are created with the broker's own rights (LocalSystem on the DC). Events 4001 to 4007 in the Application log
  record every registration and refusal.
## 6. Mail

The broker sends mail itself (one-time codes, notices), so the portal never sees a code. Use a dedicated, low-privilege
mailbox for it, for example a MailPlus account on a Synology NAS that can only send.

| `Mail` setting | Meaning |
|---|---|
| `Host` | SMTP server, for example `mail.josh-nas.com` |
| `Port` | Optional. Defaults to 587 for `StartTls`, 465 for `SslOnConnect`, 25 for `None` |
| `Security` | `StartTls` (default: upgrade a plain connection, refusing servers that don't offer it), `SslOnConnect` (TLS from the start), or `None` (no encryption; only if you set it explicitly) |
| `From`, `FromName` | Sender address and display name |
| `Username` | SMTP sign-in. Leave it out for a relay that doesn't need one |

The server's certificate is always validated (trusted chain, matching host name, not revoked); there is no switch to turn
that off. Use the name on the certificate as `Host`.

The SMTP password is **not** in `policy.json`. Store it from an elevated PowerShell window on the DC:

```powershell
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" mail set-password
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" mail test you@example.com
```

`set-password` asks for the password twice without showing it, encrypts it with DPAPI for this machine (plus SHIP's own
entropy) and saves it as `mail-password.bin` in `C:\ProgramData\SHIP Broker`, readable only by SYSTEM and Administrators.
The service picks up a new password on its next message; no restart needed. To remove it, delete that file. `mail test`
sends a test message with the current settings and prints the server's error if it fails.

Features that need mail tell the user to contact an administrator until `Host` and `From` are set (and, with a `Username`,
the password is stored).

## 7. Forgotten passwords

Off until you turn it on. Users enter their username, the broker emails an 8-digit code to the account's recovery email
(the `otherMailbox` attribute), and after entering it they choose a new password.

| `Recovery` setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns the feature on. It also needs mail (above) |
| `AllowedOus` | empty | Distinguished names of the OUs whose users may reset a forgotten password, sub-OUs included. Empty means the whole domain |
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

Events are written to the Application log in the 6000 range: 6001 code sent, 6002 no code sent (with the reason, for
example "protected (administrative) account"), 6003 sending failed, 6004 code verified, 6005 code refused, 6006 password
reset, 6007 reset refused, 6008 recovery turned off or mail missing, 6009 notice failed, 6010 unlock failed, 6011 the domain
rejected the new password. Codes, passwords and tokens are never logged.
- `EditableAttributes`: which details users may edit on their own account. SHIP knows how to check `otherMailbox` (password
  reset email) and `mobile`; other names are ignored. `[]` turns editing off.
- `PhotoEnabled`: whether users may set and remove their own photo (`jpegPhoto`, plus a 96x96 `thumbnailPhoto`).
- `BrokerWritableAttributes`: changes are always made as the signed-in user first, so AD's own permissions apply. Only when
  AD says the user may not write an attribute, and it's on this list, does the broker write it with its own rights, and
  only on that user's own account. `[]` means users can only change what AD already lets them change.

The event log records who changed which attributes (never the values), with event IDs in the 5000 range.
| Setting | Default | Meaning |
|---|---|---|
| `Group` | empty (console off) | sAMAccountName or distinguished name of the group. Nested membership counts. |
| `ProtectedActionMaxSignInAge` | `00:15:00` | Password resets, and any change to a protected account (`adminCount=1`), need a sign-in at most this old. Older sessions are sent back through sign-in first. |
| `AllowProtectedAccounts` | `true` | Set to `false` to refuse every change to protected accounts (members of groups like Domain Admins) from the console. |

Being in the group only opens the console. Every search, read and change runs as the signed-in admin, so each admin can do
exactly what Active Directory lets them do in ADUC. SHIP never changes `krbtgt`. Every change is logged with event IDs in
the 7000 range (7001 done, 7002 refused, 7003 not an admin, 7004 partly applied, 7005 refused by AD, 7006 admin group not
found).

## Troubleshooting

- **Pairing failed: ... 403**: the command was already used, is older than 30 minutes, or a newer one was created. Create
  a new one on the setup page.
- **The remote certificate is invalid**: the address reaches something other than this SHIP portal (or a different
  container instance). Check the host and port.
- Broker logs go to the Windows **Application** event log (source *SHIP Broker*).
- **mail test fails with a certificate error**: `Host` must match a name on the mail server's certificate, and the DC must
  trust its issuer and be able to check revocation (CRL/OCSP over HTTP).
- **Users say they never got a code**: look for event 6002 (why no code was sent) or 6003 (the mail server refused).
- To pair with a different portal, run `enroll` again with a new command. To pair a different broker with the portal,
  delete `broker.json` from the portal's config folder and restart the container (an admin option in the UI will replace this).
