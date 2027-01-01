# Installing the SHIP broker

The broker is a small Windows service that runs on a domain controller. It connects **out** to the SHIP portal, so the DC
needs no inbound firewall rule. It runs as `LocalSystem` because it performs directory changes on behalf of signed-in users
(see [architecture.md](architecture.md)).

Installing it is one command, pasted into PowerShell on the DC, or the setup page can run that command for you over WinRM
with a domain admin account you type in once ([below](#let-ship-install-it-for-you-winrm)).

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

1. Open `https://<your SHIP site>/setup`. From your home network you go straight in; from anywhere else, enter the setup
   code from the container log (`docker logs ship`) first ([who needs the code](#who-needs-the-setup-code)).
2. Under **Your domain controller**, pick yours: SHIP looks for domain controllers as soon as the page opens
   ([how](#finding-the-domain-controller)). Picking one fills it in below.
3. Choose **A broker on a domain controller** (the other choice, direct LDAP, is in [ldap.md](ldap.md)).
4. Choose **Install it for me** and enter a domain admin's username and password once
   ([below](#let-ship-install-it-for-you-winrm)), or **I'll paste a command on the domain controller**. The address the DC
   uses to reach the channel port (for example `wss://192.168.1.10:8443/broker/channel`) is under *Where the domain
   controller reaches SHIP*; SHIP fills in its own name and channel port.
5. To paste the command yourself: on the DC, open PowerShell with **Run as administrator** (the built-in Windows PowerShell
   5.1 is fine, so is PowerShell 7) and paste the command. It looks like this, all on one line:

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
- Every install and upgrade gets a brand-new `C:\Program Files\SHIP Broker` folder: the script stops the service, moves
  the current folder aside, creates a new one that only SYSTEM and Administrators can change (before anything is written
  to it), downloads `ship-broker.exe` into it, checks it, then creates the *SHIP Broker* service (automatic with delayed
  start, restarted 5, 30 and 60 seconds after a failure), pairs it with `-Token`, starts it and waits until it has
  connected (event 2001). An existing folder is never reused, because no check of it can prove that nobody still holds a
  handle that lets them change it later.
- The old folder becomes `C:\Program Files\SHIP Broker.previous` (replacing an older one), for a rollback. If something
  in it was owned by, or could be changed by, anyone other than SYSTEM, Administrators or TrustedInstaller (or it held a
  link), it becomes `C:\Program Files\SHIP Broker.untrusted-<date and time>` instead, is never used again, and event 3106
  records it: look at it, then delete it. Nothing is lost either way: the settings live in `C:\ProgramData\SHIP Broker`.
- If the old folder can't be moved because something still has it open, or anything fails before the new exe is in
  place, nothing is installed and the previous folder is put back. The service is started again (if it was running) only
  when the folder it would run from is known to be SHIP's own. If that folder can't be trusted, couldn't be checked (the
  check counts anything it can't read as untrusted) or couldn't be put back, the service is left stopped and set to
  **Disabled**, so it doesn't start after a restart either, and event 3106 says why. Restart the server and run the
  command again (or delete or rename the folder yourself first); a successful install sets the service back to automatic
  (delayed) start.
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

Sign-in, password changes and viewing your own profile work as soon as the broker is paired. The setup page then moves on
to [finishing setup](#finishing-setup-the-setup-wizard): sign in, choose the admin group, and set up the rest.

### Who needs the setup code

The setup code keeps a stranger on the internet from claiming a portal that isn't set up yet. On your own network it adds
nothing, so setup skips it when the browser's address is a private one (RFC 1918, loopback, link-local, or IPv6 unique
local) **and** SHIP can vouch for that address:

- the request reached the portal directly, from a private address, with none of the headers proxies add
  (`X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Port`, `Forwarded`, `X-Real-IP`, `Via`,
  `CF-Connecting-IP`, `True-Client-IP`); or
- it came through a proxy in an explicit `Ship__Hosting__TrustedProxyNetworks` list, whose `X-Forwarded-For` names a
  private address (a chain of several addresses doesn't count, and an `X-Real-IP` must name the same address).

The request must also name the portal by an IP address, `localhost`, the host of `Ship__Hosting__PublicUrl`, a
`Ship__Hosting__HostRedirects` host, or a name in `Ship__Setup__TrustedHosts__0` (and so on). Any other name could be a
stranger's, pointed at the portal's LAN address so a browser on your network opens setup for them (DNS rebinding), so
it needs the code.

Anything else needs the code: forwarding headers from anything but an explicitly trusted proxy, any proxied request while
no proxy is trusted explicitly, a trusted proxy that doesn't say who it's for, and every internet address. For example, a
NAS whose reverse proxy is `172.16.91.1/32` in `TrustedProxyNetworks` and whose LAN clients arrive (through hairpin NAT) as
`192.168.1.1` gets no code from home, while internet visitors through the same proxy do. Event 3410 records each page
opened without the code.

Two things to know:

- Behind Docker's published ports every browser can look like the Docker gateway (a private address), so the forwarding
  headers are the signal. If the portal's web port is reachable from the internet **without** a reverse proxy that adds
  any of those headers (an nginx `proxy_pass` with no `proxy_set_header` lines, Docker's userland proxy for IPv6 or
  rootless Docker), set `Ship__Setup__RequireCode=Always` until setup is done.
- A page opened without the code can pair a broker (by hand or with Install it for me), but can't turn on direct LDAP:
  that sends the service account's password to the server entered, so it still needs the code from the log.

`Ship__Setup__RequireCode` is `Auto` (the default, as above) or `Always` (the code is always needed); anything else stops
the portal starting.

### Finding the domain controller

When the setup page opens (and whenever you choose **Find my domain controller**), SHIP looks for domain controllers and
shows each one it finds as a card with its name, domain and address; picking one fills in Install it for me (and direct
LDAP's server and base DN). It looks in two ways, all within about 5 seconds:

- **DNS:** the `_ldap._tcp.dc._msdcs.<domain>` SRV records, asked of the container's DNS servers, for the domain you type,
  the container's search domains and its own domain (resolv.conf), and the parent domains of `Ship__Hosting__PublicUrl`.
- **Your network:** when the browser's address is a private one SHIP vouches for (as above), the IPv4 /24 around it is
  scanned on port 389 (32 addresses at a time, 300 ms each), and every answer is confirmed with an anonymous read of the
  directory's rootDSE (only `dnsHostName`, `defaultNamingContext` and what shows it's a domain controller). Public ranges
  and loopback are never scanned.

Only someone who may run setup (with the code, or on the home network) can start it, each browser at most every 10
seconds and two searches at a time; events 3411 and 3412 record it. Nothing it sends is secret. Check the name on the card
before you enter a domain admin's password for it.

### Finishing setup: the setup wizard

Once the broker is paired (or direct LDAP is on), the setup page offers **Sign in and finish setting up**. You sign in with
your own directory account (a named one: the built-in Administrator can't sign in to SHIP, see
[Accounts that can't sign in](#accounts-that-cant-sign-in)), and `/setup/wizard` walks through:

1. **Admin group.** Who may use Settings and the directory admin console, defaulting to Domain Admins (found by its RID,
   512, so a non-English domain's own name for it is suggested). Only a domain
   administrator can choose it here: the broker (`setup.claim-admin`) writes `Admin:Group` only while `policy.json` names
   no admin group at all (a missing file counts as none), for a valid session with a recent sign-in whose own token on the
   DC (S4U, as every admin check reads it) holds BUILTIN\Administrators (S-1-5-32-544) and the chosen group, nested groups
   included, and from inside `Admin:AllowedNetworks` if that's already set. A group that takes in everyone or every
   computer is refused, told by its SID, never its name: Everyone, Authenticated Users, Interactive, Network and the other
   well-known logon groups, BUILTIN\Users and BUILTIN\Guests, and the domain's Domain Users, Domain Guests, Domain
   Computers and Domain Controllers (RIDs 513 to 516, and the read-only and cloneable DC groups). It checks all of that again while holding the
   lock every directory and policy change takes, reads `policy.json` again right before writing, and refuses whatever it
   can't tell (events 3400 to 3402, and 8001 for the change). Once `Admin:Group` is there, this always refuses, and only
   Settings changes it, with its rules against locking yourself out. Direct LDAP mode can't tell domain administrators
   apart, so there the admin group comes from the setup page's direct LDAP form or `policy.json` in the portal's config
   folder.
2. **Import from PWM** (optional): the same import as Settings, Import from PWM. What you import fills the next steps.
3. **Sign-in and authenticator**, **Admin access** (anywhere, or only the networks you pick: it shows the address SHIP sees
   for you and suggests its /24, under the same `TrustedProxyNetworks` rules as Settings), **Password recovery**,
   **Registration** (CN=Users works for where accounts go, and the sign-in domain is picked from the domain's UPN suffixes)
   and **Mail** (the SMTP password is write-only, as in Settings).
4. **More settings**, for anything else (what the PWM import set shows as set), and a **summary**.

Every step saves through Settings with its checks, recent sign-in and audit; there's no second way to change the policy.
Each can be skipped ("Do this later"). How far setup has got comes from `policy.json` itself: a step is done once its
section (for Admin access, `Admin:AllowedNetworks`) is written there, even at its defaults, so an install set up by hand
picks up at the right step. Until every step is done, admins see a **Finish setting up SHIP** card on Home with what's
left; **Hide this** hides it in that browser, and Settings, Guided setup opens the wizard any time.

### Accounts that can't sign in

SHIP never signs in the domain's built-in **Administrator** (RID 500), **Guest** (501) or **krbtgt** (502), computer
accounts or disabled accounts, with a password or with Microsoft, and they can't use password recovery either. The built-in
Administrator is what password spraying goes after, because it never locks out. Its password still works everywhere else
(RSAT, WinRM, Remote Desktop); only SHIP refuses it.

The read-only bind accounts that **Connect an app** makes for LDAP apps are refused the same way, by every route: password
sign-in, Microsoft sign-in, "Sign in with SHIP" (OpenID Connect), changing a password, authenticator codes and password
recovery. An account counts when it is inside the OU, or a direct member of the group, that the broker recorded by
objectGUID in the [`AppAccounts`](#appaccounts-the-app-accounts-ou-and-group) section of `policy.json`. Names don't
matter: renaming them changes nothing, and another OU or group called `SHIP Apps` or `SHIP App Readers` has no effect.
Both are checked, because an account may have been moved, or another one added to the group by hand. SHIP won't rename or
move the recorded OU or group, only lets what is inside the OU join the group (never your own account), and won't move your
own account into the OU. The helpdesk and family accounts never change an app account either. The account's password still works for what it is for: an app's LDAP bind, which SHIP isn't part
of. SHIP doesn't set `userWorkstations` or `logonHours` on these accounts, because the directory can apply both to an LDAP
bind too.

A password sign-in for these accounts gets exactly the answer a wrong password gets ("That username and password didn't
work"), so the public page can't be used to find out which accounts exist or may sign in. The broker records the real
reason: event 1002, `Sign-in refused for 'Administrator': account may not use SHIP.` A Microsoft sign-in that matches one
gets the usual "isn't linked to an account that can sign in here" answer, and event 1102 with the same reason.

So set SHIP up, and use the admin console, with a **named admin account**: a member of Domain Admins for the setup
wizard's first step, and of `Admin:Group` after that. On a small domain where the built-in Administrator is the only
domain admin, add a named account to Domain Admins (or to the group you choose for SHIP) before you start.

### Let SHIP install it for you (WinRM)

Instead of pasting the command, you can open **Install it for me** in step 4 and enter the DC's name and a domain admin's
username and password once. The portal signs in to the DC with WinRM, runs exactly the same pinned command there (with this
setup's pairing token), and shows what the installer prints as it goes. The broker pairs itself as usual, and the setup page
shows **Connected**.

The password is held in the portal's memory only while that install runs. It is never written to disk, the log or the
page, and SHIP drops it when the install ends, however it ends (finished, failed, cancelled, or five minutes without an
answer to the certificate question below). Only someone who entered the setup code sees the option, and only one install runs
at a time. It's part of the broker choice in step 2: while it runs, setup can't switch to [direct LDAP](ldap.md), and once
direct LDAP is chosen (or being set up) nothing is installed for you, so a portal never ends up with both. A setup page
unlocked with an older setup code (a new one is made when a broker is unpaired or direct LDAP is turned off) can't start
an install either: reload it and enter the new code.

What the DC needs:

- **WinRM**, which runs on every Windows Server by default. **HTTPS (port 5986) is strongly preferred**: SHIP always tries it
  first. If you don't have an HTTPS listener yet, create one on the DC from an elevated PowerShell window. A certificate from
  your enterprise CA for the DC's name is best; a self-signed one works too, because SHIP shows you its thumbprint to check:

  ```powershell
  $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
  $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
      $_.HasPrivateKey -and $_.DnsNameList.Unicode -contains $fqdn -and $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.1'
  } | Sort-Object NotAfter -Descending | Select-Object -First 1
  if (-not $cert) { $cert = New-SelfSignedCertificate -DnsName $fqdn -CertStoreLocation Cert:\LocalMachine\My }
  New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force
  New-NetFirewallRule -DisplayName 'WinRM over HTTPS' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
  ```

  If the portal doesn't trust the certificate (self-signed, or from a CA the container doesn't know, which is usual), the
  setup page shows its thumbprint and SHA-256 and waits. Compare the thumbprint with what
  `winrm enumerate winrm/config/listener` shows on the DC for the HTTPS listener, then choose **It matches, continue**. SHIP
  then only signs in if the DC presents exactly that certificate.
- **HTTP (port 5985)** only if you tick *If HTTPS isn't set up on the DC, use HTTP with encryption*, and only when HTTPS
  doesn't answer. WinRM's default listener and firewall rule already allow it. Every message is encrypted with the NTLM
  session key (WinRM's own message encryption, which SHIP insists on), but nothing proves the portal reached the real DC,
  and NTLM's encryption is RC4. Use it only on a network you trust, and prefer setting up HTTPS.
- **An account in Domain Admins** (anyone in the DC's Administrators group), typed as `DOMAIN\username` or
  `username@domain`. WinRM only lets administrators in by default.
- **NTLM** for incoming sign-ins on the DC, which Windows allows by default. The container has no Kerberos libraries or
  Kerberos configuration, so SHIP signs in with .NET's own NTLMv2. It names the DC (`HTTP/<name>`) and, over HTTPS, binds the
  sign-in to the TLS connection (extended protection), so the DC can refuse a sign-in relayed from somewhere else. If your
  domain blocks incoming NTLM (*Network security: Restrict NTLM: Incoming NTLM traffic*), paste the command instead.
- The portal container must reach the DC on port 5986 (or 5985). The DC still needs what the pasted command needs: github.com
  over HTTPS and the portal's channel port.

What SHIP runs is `powershell.exe -NoProfile -NonInteractive -Command ...` with the command from the *Paste a command* tab
inside (sent as base64 and decoded on the DC), plus `-Unattended`, which makes the script end with exit code 1 when
something fails so the setup page can tell. So the hash checks, the attestation check and the event log entries are the same
as when you paste it (the installer's events name the domain admin account as who ran it). The portal writes its side to its
own log (events 3301 to 3309, see [section 7](#7-event-ids)), never the password or the pairing token.

To turn the option off, set `Ship__RemoteInstall__Enabled=false` in the container's environment. It is only offered by portal
images built from a release, like the one-paste command.

Why WinRM and not SSH: WinRM is on every Windows Server out of the box, while the OpenSSH server has to be added and
enabled before Windows Server 2025, and SSH would need its own host key check and a third-party SSH library in the portal.
Signing in to WinRM needs nothing in the container beyond .NET itself.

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
command without a token. Paste it into PowerShell (**Run as administrator**) on the DC. It stops the service, installs the
new `ship-broker.exe` in a new folder (keeping the old folder as `SHIP Broker.previous`), starts it again and waits until
it has reconnected. The pairing, `policy.json` and the mail password stay as they are, and so do signed-in sessions: the
key session tickets are signed with is kept in `ticket-key.bin` (see [Sessions](#sessions-the-session-ticket-key)), so
nobody is signed out by an upgrade or a restart. The one exception is the upgrade to the first version that keeps it:
that version makes the key when it starts, so everyone signs in again once (event 5230).

### Updating from the portal

From SHIP 1.6, a broker can update itself when an admin selects **Update now** on the banner. The portal only asks for the
version it was released with; the broker decides the rest:

1. It refuses unless the admin is allowed the console from where they are and confirmed it's them within
   `Admin:ProtectedActionMaxSignInAge` (15 minutes by default), whatever **Confirm it's you** is set to. Not from a frame,
   not more than three times an hour, and one update at a time.
2. It downloads `broker-manifest.json`, `broker-manifest.sig` and `ship-broker.exe` from
   `https://github.com/joshlove007/SHIP/releases/download/v<version>/` only (redirects only to GitHub's own hosts, over
   HTTPS), through the system proxy if there is one, in at most 10 minutes. A DC that can't reach github.com gets a clear
   refusal; paste the command instead.
3. It checks the manifest's signature against the release keys compiled into the broker, that it's for this product,
   repository and version, that the version is newer than the running one (never older, and a prerelease only for a broker
   that runs one), and the file's SHA-256 (events 3111 or 3112).
4. It puts the release in `C:\Program Files\SHIP Broker.update`, copies itself to `SHIP Broker.updater` and starts the
   one-off scheduled task **SHIP Broker update** (SYSTEM), which runs that copy with `apply-update`. All these folders get
   the install folder's locked permissions, and an update refuses to start while any of them exists and can't be trusted.
5. The updater checks the staged files again, stops the service, renames `SHIP Broker` to `SHIP Broker.previous` and
   `SHIP Broker.update` to `SHIP Broker`, and starts the service (3113). Sign-ins and changes pause for about a minute.
6. When the portal accepts the new broker (it sends a request, or keeps the connection open for 15 seconds after the
   hello), the broker writes `connected.json`; seeing it within five minutes means success (3114). A broker the portal turns
   away at once doesn't count. Otherwise the updater renames the new folder to `SHIP Broker.failed`, puts
   `SHIP Broker.previous` back and starts it (3115). If the portal itself doesn't answer, it waits up to 30 minutes longer
   before deciding; "answers" means it accepts a TCP connection on the channel port, which is enough to tell "the portal is
   down" from "the new broker is broken" without a second HTTP client and certificate check in the updater. After a reboot
   mid-wait, the new broker gets a fresh five minutes.
7. Where it is lives in `C:\ProgramData\SHIP Broker\update.json`, so after a crash or a reboot the task (it also runs at
   startup) finishes the update or rolls it back. If neither version can be put back, it logs 3116 with what is on disk:
   install again with the pasted command. The task deletes itself at the end, and the next service start removes
   `SHIP Broker.updater`. Installing by hand with the pasted command also deletes a leftover task and an unfinished
   `update.json`, so an update the install replaced can't carry on after the next reboot.

The pasted command keeps working and stays under **Or do it by hand**. Brokers older than 1.6 can't update themselves, so
each one is upgraded once more by pasting the command. Until SHIP's release keys are set up (see "Release signing keys" in
[development.md](development.md)), brokers say they can't update themselves and the banner shows only the command.

The `BrokerUpdates` settings section turns it off (`AllowFromPortal`) and can have the broker check GitHub once a day and
report a newer release (`CheckDaily`, off by default, event 3117). The daily check never installs anything.

So the usual order is: update the portal container, then update the broker from the banner or paste the update command on
the DC. To go back, stop the service,
rename `C:\Program Files\SHIP Broker` to something else, rename `SHIP Broker.previous` to `SHIP Broker` and start the
service again. Going back to a version without `ticket-key.bin` signs everyone out, and such a version refuses a
`policy.json` with a `Sessions` section (an unknown section), so remove that section first if you added one.

## 4. Uninstalling

Download `install-broker.ps1` from any [release](https://github.com/joshlove007/SHIP/releases) and run it on the DC from
PowerShell opened with **Run as administrator**:

```powershell
.\install-broker.ps1 -Uninstall
```

It stops and deletes the service, removes the *SHIP Broker channel* certificate and its key from `LocalMachine\My`, and
deletes `C:\Program Files\SHIP Broker`, the `SHIP Broker.previous` folders earlier upgrades left behind, and an update's
`SHIP Broker.update`, `.updater` and `.failed` folders and its **SHIP Broker update** scheduled task. It leaves any
`SHIP Broker.untrusted-<date and time>` folder (and an install folder that can't be trusted) for you to look at and delete,
and lists them. It keeps `C:\ProgramData\SHIP Broker` (`policy.json` and the mail password) for a
later reinstall; add `-RemoveData` to delete that too. A reinstalled broker has to be paired again. To pair a different
broker with the portal, delete `broker.json` from the portal's config folder and restart the container. The OpenID Connect
signing keys (see [OidcClients](#oidcclients-sign-in-with-ship-for-other-apps)) stay in the machine key store either way, so
a reinstall that kept the data folder signs with the same key; after `-RemoveData`, delete them with
`certutil -csp "Microsoft Software Key Storage Provider" -delkey "SHIP OIDC signing <id>"` (`certutil -csp "Microsoft Software
Key Storage Provider" -key` lists them).
## 5. Policy (`policy.json`)

What the broker lets people do is decided on the DC, in `C:\ProgramData\SHIP Broker\policy.json`, next to `broker.json`.
The easiest way to change it is **Settings** in the portal (`https://<your SHIP site>/settings`), open to members of the
admin group (`Admin:Group`, which [the setup wizard](#finishing-setup-the-setup-wizard) sets). Settings shows every section below with its description and
default, checks each value, and saves it here through the broker; changes apply right away, with no restart.

You can still edit the file by hand from an elevated editor (only SYSTEM and Administrators can change that folder; create
the file if it doesn't exist yet). The broker notices when the file is saved and applies it within a second. If the new
file can't be used (it isn't valid JSON, or a setting has the wrong type or breaks its rules), the broker keeps the last
good settings, logs event 8003 with what's wrong, and Settings shows it at the top of the page. Until you fix or undo that
edit, Settings saves nothing, so it never writes over it. Saving a section in Settings writes the whole file again
(comments in it are not kept); a setting or section already in the file stays there, even when saved back to its default.

A section the broker can't read when the service starts (for example a misspelled setting, or a password typed into the
file) shows in Settings as an error with the reason, and without its settings: it can't be saved there, because that would
replace what you wrote with values you never saw, and saving other sections leaves it exactly as it is. Fix it in the file,
or use **Reset this section to defaults**, which removes the section from the file (write-only settings such as the SMTP
password are kept; event 8001 records the reset).

How Settings is protected:

- The broker checks every request: a valid session of a member of the admin group, exactly like the directory admin console.
- Saving needs a recent sign-in (`Admin:ProtectedActionMaxSignInAge`). Older sessions are sent through sign-in first.
- A change made from an older copy is refused (someone else saved meanwhile, or the file was edited by hand).
- Actions such as Send test email need a recent sign-in too.
- Admins can't lock themselves out: the admin group can only be changed to a group they're in, and can't be removed there.
  Nor can it become a group that takes in everyone or every computer (Domain Users, Authenticated Users and the like, told
  by SID), as in [the setup wizard](#finishing-setup-the-setup-wizard).
- Event 8001 records who changed which settings, with the new values; write-only settings (the SMTP password) are only
  recorded as changed or cleared, never their value. Event 8002 records refusals.
- The broker writes the file in one step (a new file moved over the old one), so it keeps the folder's SYSTEM and
  Administrators only permissions.

A few rules apply to every section:

- The file and every section in it are optional. Anything you leave out keeps its default, and the optional features
  (registration, recovery, the admin console, the helpdesk, people search, Entra sign-in, authenticator apps) stay off until you turn them on.
- A list you set replaces the default list completely, and `[]` means an empty list. Write lists as JSON arrays: anything
  else where a list belongs (a string, even `""`, `null`, `{}`, or a `null`, `[]`, `{}` or blank text inside the array) is refused
  rather than guessed at, because an empty list sometimes means "no restriction" (for example `AllowedOus`). In a list of
  groups of settings (such as recovery `Profiles`), each item must be an object with at least one setting.
- A setting name the broker doesn't know (a typo such as `"AllowedOu"`), or a section name it doesn't know (such as
  `"Profle"`), is refused too, instead of being ignored. Each section, and each group of settings inside one, must be a
  JSON object (`{}` keeps the defaults); `null`, `[]` or a plain value there is refused.
- A setting can also be written as one flattened name, the way .NET configuration reads it (`"Registration:Enabled": false`
  next to or instead of `"Registration": { ... }`). Settings and the setup wizard count it as written like the nested form,
  and saving that section in Settings writes it back as one `"Registration": { ... }` object (a reset removes both forms).
- A single setting (a switch, number, text or choice) must be a single value, not `null`, a list or an object.
  A choice (such as `Security`) must be one of its names; numbers and comma lists are refused. Durations are positive and
  written with all three parts, hours:minutes:seconds with hours 0 to 23 (`"00:15:00"`), and days as `"1.00:00:00"`: a
  bare number such as `15`, `"15:00"` and `"24:00:00"` are refused, since .NET would read them as 15 days, 15 hours and
  24 days.
- A file that breaks any of these rules when you edit it by hand isn't applied: the broker keeps the last good settings
  and logs event 8003 naming the setting. Settings refuses to save such values too.
- If a setting can't be read when the service starts (for example `"Enabled": "yes"`, or an unknown name), or a section
  breaks the rules Settings checks (a number out of range, an OU that isn't a distinguished name, settings that contradict
  each other), that section isn't used: requests that need it fail, events 8007 and 2006 in the Application log name the
  setting, and Settings shows the section as a problem with **Reset this section to defaults** offered. Other features
  keep working: sign-in, password changes and recovery lookups never depend on `Registration` (its suffix only counts
  while registration is set up), the sign-in page just doesn't offer registration, `Mail` that can't be used counts as
  mail not configured, `Notifications` that can't be used only means no notices or reminders go out, and the admin console's user page leaves out whether security answers or an authenticator app
  are set (it still hides the attributes those sections name in `policy.json`). A `ProofOfWork` section that can't be used counts as its defaults (the bot check on). Recovery needs both `Recovery` and
  `SecurityQuestions`, and `Authenticator` too while any recovery profile takes authenticator codes, so if one of them
  can't be used every recovery request fails the same way, before any account is looked up; name-matched Entra sign-ins
  are refused while `Admin` can't be used, since nobody can be shown not to be an admin. While `PasswordRules` can't be
  used no new password is accepted anywhere (password changes, recovery, registration, admin resets and new users; event
  1301), since accepting them without the rules you asked for would fail open; signing in still works. An `Authenticator` section that
  can't be used doesn't stop signing in when what's written in it can't have asked for a code (it leaves `Enabled` out
  or `false`, or says `"SignIn": "Off"`); otherwise SHIP can't tell who must give a code, so password and Microsoft
  sign-ins are refused (event 1221) until it's fixed. `Enabled` or `SignIn` written as `null`, an object or a list
  counts as "can't tell", not as off. Likewise, while `SecurityQuestions` or `Authenticator` can't be used, an
  `Attribute` written as something other than a name stops the admin console reading attributes, since it can't tell
  which one to keep hidden. An unknown section name makes every feature refuse. If the file can't be read at
  all when the service starts (not valid JSON, a setting written twice, or `"[]"` / `"{}"` in quotes), the broker doesn't
  fall back to the defaults, which could be more permissive than what you wrote: every feature that reads the policy
  refuses (event 2006 on each request) and event 3006 names the problem. Signing in is refused then too, since the file
  might ask for authenticator codes. Either way, saving the fixed file is enough.

Here is a complete example with every section. Copy the parts you need:

```json
{
  "AppAccounts": { "Ou": "3f0f6c2e-6a55-4a41-9f0e-3c1c6c6f2b11", "Group": "8b2a1d7c-0c0e-4a1a-9d55-6f3f2a9e4c20" },
  "Registration": {
    "Enabled": true,
    "CreateIn": "OU=Registered,DC=example,DC=com",
    "UpnSuffix": "example.com",
    "RequireApproval": false,
    "VerifyRecoveryEmail": "Required",
    "MaxPerHour": 10
  },
  "PasswordRules": {
    "MinimumLength": 12,
    "RejectAccountNames": true,
    "MaxCharacterRun": 3,
    "MinimumStrength": "Good",
    "BannedWords": [ "example", "widgetpro" ],
    "RejectSeasonsWithYears": true,
    "BreachCheck": "Online",
    "BreachThreshold": 1,
    "BreachTimeout": "00:00:05",
    "WhenBreachCheckFails": "Allow",
    "AdminResets": "Warn"
  },
  "Recovery": {
    "Enabled": true,
    "AllowedOus": [ "OU=People,DC=example,DC=com" ],
    "EmailCode": "Required",
    "PushCode": "Optional",
    "SecurityQuestions": "Optional",
    "UnlockOnReset": true,
    "NotifyOnReset": true,
    "Profiles": [
      { "Name": "Administrators", "Groups": [ "Domain Admins" ], "AllowProtectedAccounts": true,
        "EmailCode": "Required", "SecurityQuestions": "Required", "CorrectAnswersRequired": 2 }
    ]
  },
  "SecurityQuestions": {
    "Enabled": true,
    "Questions": [ "What street did you grow up on?", "What was the name of your first pet?", "In what city were you born?" ],
    "QuestionsToSet": 3,
    "QuestionsToAsk": 2,
    "Storage": "DirectoryAttribute",
    "Attribute": "pwmResponseSet"
  },
  "Authenticator": {
    "Enabled": true,
    "SignIn": "RequiredForAdmins",
    "EnrollmentDeadline": "2027-03-31",
    "Storage": "BrokerFiles"
  },
  "Passkeys": {
    "Enabled": true,
    "SiteAddress": "https://id.example.com"
  },
  "ProofOfWork": {
    "Enabled": true,
    "BaseDifficulty": 18,
    "MaxDifficulty": 22,
    "SignInAfterFailures": 3
  },
  "Mail": {
    "Host": "mail.example.com",
    "Port": 587,
    "Security": "StartTls",
    "From": "ship@example.com",
    "FromName": "SHIP",
    "Username": "ship@example.com"
  },
  "MailTemplates": {
    "Templates": [
      { "Mail": "RecoveryCode", "Subject": "Your Example Co. reset code",
        "Body": "Hi {DisplayName},\n\nEnter this code on the password reset page:\n\n{Code}\n\nIt expires in {ExpiresIn}. Reset at {PortalAddress}." }
    ]
  },
  "PushChannels": {
    "NtfyEnabled": true,
    "NtfyServer": "https://ntfy.sh",
    "PushoverEnabled": false,
    "SecurityNotices": true,
    "Storage": "BrokerFiles"
  },
  "AuditForwarding": {
    "Enabled": true,
    "Host": "siem.example.com",
    "Port": 6514,
    "Protocol": "Tls",
    "MinimumSeverity": "Information",
    "EventIds": [ "1000-1999", "6000-8999" ],
    "Facility": "AuthPriv",
    "QueueSize": 10000
  },
  "AdminAlerts": {
    "GroupChanges": true,
    "BrokerOffline": true,
    "LockoutStorms": true,
    "LockoutStormAccounts": 5,
    "RecoveryAbuse": true,
    "RecoveryAbuseAttempts": 30,
    "Email": true,
    "Push": true,
    "WebhookUrl": "https://hooks.example.com/ship",
    "AllowPrivateNetwork": false
  },
  "Notifications": {
    "PortalAddress": "https://passwords.example.com",
    "SendTo": "RecoveryEmail",
    "ContactText": "Call the help desk on 555-0100.",
    "PasswordChanged": true,
    "ContactChanged": true,
    "AuthenticatorChanged": true,
    "SecurityQuestionsChanged": true,
    "AccountUnlocked": true,
    "AccountLocked": true,
    "NewSignIn": true,
    "RemindersEnabled": true,
    "ReminderDays": [ "14", "7", "3", "1" ],
    "ReminderTime": "08:00",
    "ReminderOus": [ "OU=People,DC=example,DC=com" ],
    "ReminderGroups": [],
    "MaxRemindersPerRun": 500,
    "RemindersPerMinute": 30
  },
  "Profile": {
    "EditableAttributes": [ "otherMailbox", "mobile" ],
    "VerifyRecoveryEmail": "Required",
    "NotifyPreviousRecoveryEmail": true,
    "PhotoEnabled": true,
    "BrokerWritableAttributes": [ "otherMailbox", "mobile", "jpegPhoto", "thumbnailPhoto" ]
  },
  "SecureAccount": {
    "Enabled": true,
    "LinkLifetime": "7.00:00:00"
  },
  "Sessions": {
    "PersistentKey": true
  },
  "Admin": {
    "Group": "SHIP Admins",
    "AllowedNetworks": [],
    "ConfirmItsYou": true,
    "ConfirmEveryHours": 8,
    "ProtectedActionMaxSignInAge": "00:15:00",
    "AllowProtectedAccounts": true,
    "AllowSelfChanges": false,
    "AllowAttributeEditing": true,
    "ReadOnlyAttributes": [],
    "HiddenAttributes": [],
    "AllowLapsReveal": true,
    "AllowBitLockerReveal": true,
    "RevealMaxSignInAge": "00:15:00"
  },
  "AdminTemplates": {
    "Templates": [
      { "Name": "Staff", "Kind": "User", "DefaultOu": "OU=People,DC=example,DC=com", "UpnSuffix": "example.com",
        "Attributes": [ { "Attribute": "company", "Value": "Example Ltd" } ], "Groups": [ "Staff" ] },
      { "Name": "Team group", "Kind": "Group", "DefaultOu": "OU=Groups,DC=example,DC=com", "GroupScope": "Universal" }
    ]
  },
  "Queries": {
    "Enabled": true,
    "MaxResults": 5000,
    "AllowBulkActions": true,
    "MaxBulkObjects": 500,
    "BulkAttributes": [ "description", "title", "department", "company", "physicalDeliveryOfficeName" ]
  },
  "ImportExport": {
    "Enabled": true,
    "MaxRows": 500,
    "AllowPasswordColumn": false,
    "Attributes": [ "givenName", "sn", "displayName", "description", "title", "department", "company", "telephoneNumber", "mail" ],
    "MaxExportRows": 5000,
    "AllowedObjectTypes": [ "User", "Group", "Computer", "Contact" ]
  },
  "History": {
    "AttributeHistory": true,
    "Activity": true,
    "MaxEventsScanned": 5000,
    "ActivityDays": 90
  },
  "AdminLifecycle": {
    "AllowDelete": true,
    "AllowSubtreeDelete": false,
    "MaxSubtreeDelete": 500,
    "MaxBulkMove": 100,
    "CopyAttributes": [ "company", "department", "title", "physicalDeliveryOfficeName", "streetAddress", "l", "st", "postalCode", "c", "co", "countryCode", "manager", "profilePath", "homeDirectory", "homeDrive", "scriptPath" ]
  },
  "RecycleBin": {
    "AllowRestore": true,
    "MaxScanned": 2000
  },
  "AdminLockout": {
    "Enabled": true,
    "LookbackHours": 24,
    "MaxEvents": 5000,
    "AllDomainControllers": false
  },
  "Cleanup": {
    "InactiveDays": 90,
    "NeverSignedInDays": 30,
    "IncludeExpired": true,
    "IncludeComputers": true,
    "ExcludeGroups": [ "Service Accounts" ],
    "ExcludeOus": [],
    "MaxScanned": 5000,
    "ScheduleEnabled": true,
    "ScheduledAction": "ReportOnly",
    "RunTime": "03:00",
    "EveryDays": 7,
    "ReportTo": [ "it@example.com" ],
    "Ous": [],
    "WarnDays": 14,
    "MaxChangesPerRun": 50
  },
  "Reports": {
    "Enabled": true,
    "MaxUsers": 2000,
    "MaxEventsScanned": 50000
  },
  "Family": {
    "Enabled": true,
    "KidOus": [ "OU=Kids,OU=Family,DC=example,DC=com" ],
    "ParentAttribute": "Manager",
    "ParentsCanManage": true,
    "MaxSignInAge": "00:15:00",
    "MaxExtension": "03:00:00",
    "Template": "Kid",
    "UsernameScheme": "FirstDotLast",
    "PasswordPolicy": "Kids",
    "Schedules": [
      { "Name": "School nights", "Days": "Sun-Thu", "From": "07:00", "To": "21:00" },
      { "Name": "Weekends", "Days": "Fri,Sat", "From": "08:00", "To": "22:00" }
    ],
    "Bedtime": false
  },
  "PasswordPolicies": {
    "AllowChanges": true,
    "ShowOwnPolicy": true
  },
  "AdminDelegation": {
    "AllowDelegation": true,
    "AllowCustomPermissions": true,
    "AllowBroadTrustees": false,
    "MaxEntriesPerChange": 100
  },
  "Helpdesk": {
    "Enabled": true,
    "Groups": [ "Helpdesk" ],
    "ScopeOus": [ "OU=People,DC=example,DC=com" ],
    "ProfileFields": [ "title", "department", "mail", "telephoneNumber" ],
    "UnlockVerification": "AnyMethod",
    "ResetAuthenticatorVerification": "CodeOrAuthenticator",
    "AllowSetPasswordLink": true,
    "AllowTypedPassword": false
  },
  "People": {
    "Enabled": true,
    "SearchBases": [ "OU=People,DC=example,DC=com" ],
    "ExcludeGroups": [ "Service Accounts" ],
    "ResultFields": [
      { "Attribute": "title", "Label": "Job title" },
      { "Attribute": "mail", "Label": "Email" }
    ]
  },
  "AppTiles": {
    "Tiles": [
      { "Name": "Jellyfin", "Url": "https://jellyfin.example.com", "Category": "Media", "Icon": "builtin:movie", "UsesPassword": true },
      { "Name": "Vaultwarden", "Url": "https://vault.example.com", "Groups": [ "Family" ] }
    ]
  },
  "Dock": {
    "Hosts": [
      { "Origin": "https://homepage.example.com", "Name": "HomePort", "Capabilities": [ "theme", "navigate", "sections", "badge" ],
        "Search": "Pages", "AllowConsole": false, "AccountPages": false, "PairedAt": "2026-12-21T22:00:00Z", "PairedBy": "jane.admin" }
    ]
  },
  "EntraSignIn": {
    "Enabled": true,
    "TenantId": "00000000-0000-0000-0000-000000000000",
    "ClientId": "11111111-1111-1111-1111-111111111111",
    "AccountMatching": "OnPremisesSid",
    "AllowedGroups": [],
    "RequireMfa": false
  },
  "OidcClients": {
    "Issuer": "https://ship.example.com",
    "Clients": [
      { "ClientId": "homeport", "Name": "HomePort", "RedirectUris": [ "https://home.example.com/auth/callback" ],
        "AllowedGroups": [ "Family" ], "AllowedScopes": [ "openid", "profile", "email", "groups" ],
        "GroupClaimFilter": [ "HomePort-Admins", "Family" ], "HomePortal": true }
    ],
    "KeyAnnouncePeriod": "7.00:00:00",
    "RetiredKeyPeriod": "1.00:00:00"
  }
}
```

### Registration: people create their own accounts

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns self-registration on. It also needs `CreateIn` and `UpnSuffix` |
| `CreateIn` | none | Distinguished name of the OU new accounts are created in. Create that OU first; nothing else in the directory is touched |
| `UpnSuffix` | none | The domain part of new logins and email addresses (`first.last@example.com`) |
| `RequireApproval` | `false` | Leaves new accounts disabled, with the description *Pending approval (SHIP self-registration)*, until an admin approves them on [Pending accounts](#pending-accounts) (or enables them in ADUC) |
| `NotifyAddresses` | none | Who is emailed when an account is waiting for approval. Needs [mail](#mail-sending-codes-and-notices) |
| `VerifyRecoveryEmail` | `Off` | `Required` emails a code to the recovery email people enter and creates the account only once the code is entered (see [Confirming a new recovery email](#confirming-a-new-recovery-email)). Needs [mail](#mail-sending-codes-and-notices); without it, registration refuses |
| `MaxPerHour` | `10` | New accounts for everyone together per hour. The portal also limits attempts per visitor |

- `UpnSuffix` doesn't have to be the AD domain's DNS name; if it isn't, list it as an alternative UPN suffix in *Active
  Directory Domains and Trusts* so ADUC offers it too.
- The broker generates every name itself (`first.last`, up to 20 characters for the pre-Windows 2000 name, with a number
  added when it's taken). Registrants only enter their details and a password, and the domain's password policy applies.
- Accounts are created with the broker's own rights (LocalSystem on the DC). Events 4001 to 4007 record every registration
  and refusal.

#### Pending accounts

While `RequireApproval` is on, admins get **Directory admin › Pending accounts** (`/admin/registrations`). It lists the
disabled accounts under `CreateIn` that still carry the pending description, have never signed in and still have the
password they registered with (up to 100 at a time). Approve here rather than in ADUC: enabling an account in SHIP removes the description, ADUC leaves it, and an
account approved there but never used would be listed again if someone disabled it. OpenLDAP doesn't record sign-ins, so
there "never signed in" isn't checked: the description and the password's age are what count.

- **Approve** turns the account on and clears the description.
- **Decline** leaves the account turned off and changes its description to *Declined (SHIP self-registration)* with the day
  and the admin. Nothing is deleted: delete it from its page if you want the username back.

Both run with the admin's own rights in AD, follow the console's usual checks and are audited, and the person is emailed
which it was (when mail is set up). On the Linux broker, which has no object management, the broker's own account changes the
description.

### PasswordRules: rules for new passwords

Two kinds of rule, and only one holds everywhere:

| | Where it's set | Where it's enforced |
|---|---|---|
| The directory's own password policy (in Active Directory, the domain and fine-grained policies) | The directory; with the Windows broker also Directory admin, Password policies | **By the directory, wherever a password is changed.** An admin reset in ADUC or PowerShell still has to meet length and complexity, but skips history and minimum age |
| `PasswordRules` (this section) | Settings, Password rules | **Only in SHIP**: Ctrl+Alt+Del, ADUC and other directory tools don't apply them. Admin resets in SHIP follow `AdminResets`, which only warns by default |

The domain's password policy (length, complexity, history) always applies. These rules come on top, wherever someone
chooses a new password in SHIP: changing their password, a forgotten password, self-registration, and the passwords admins
choose for others (resets, new users from the New user wizard, and Copy) as `AdminResets` says. Every rule is off until you
set it.

| Setting | Default | Meaning |
|---|---|---|
| `MinimumLength` | `0` | At least this many characters. Only counts when it's more than the domain's own minimum |
| `RejectAccountNames` | `false` | Refuses passwords containing the username, given name, surname or any part of the display name of 3 or more characters, ignoring case and look-alikes (`L@ngl3y` contains `langley`). Stricter than the domain's own check, which only looks at the username and display name as typed. For an existing account (a change or a forgotten password) the broker reads `givenName` and `sn` with its own rights; a name it can't read just isn't checked |
| `MaxCharacterRun` | `0` (off) | The longest run of repeated or consecutive characters allowed: `3` allows `aaa` and `123` but not `aaaa`, `1234` or `dcba`. 1 is refused (every password has runs of 1) |
| `MinimumStrength` | `Off` | `Weak`, `Fair`, `Good` or `Strong`: the weakest score on the strength meter the broker accepts (see below). `Good` is a sensible choice |
| `BannedWords` | `[]` | Words no password may contain, ignoring case, spaces in the word and look-alikes (`C0nt0s0` contains `contoso`): your organization's name, products, the town. Each needs 3 or more letters; at most 1,000 |
| `RejectSeasonsWithYears` | `false` | Refuses a season or month next to a year, such as `Summer2025`, `winter-24` or `2026January` |
| `BreachCheck` | `Off` | `Online` looks new passwords up in [Have I Been Pwned](https://haveibeenpwned.com/Passwords) (see the privacy notes below); `Offline` searches a hash file you downloaded (`OfflineFile`) |
| `BreachThreshold` | `1` | Refuses a password seen in breaches at least this many times |
| `BreachTimeout` | `00:00:05` | How long to wait for the online service, from 1 second to 1 minute |
| `WhenBreachCheckFails` | `Allow` | What happens when the check can't be done (no answer in time, the file can't be read): `Allow` the password (the other rules still apply) and log event 1302, or `Refuse` it |
| `OfflineFile` | none | For `Offline`: the full path, on the DC, of the SHA-1 file from the [Have I Been Pwned downloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader) (`pwnedpasswords.txt` from `--single`, sorted by hash), or of the folder of range files it writes without `--single`. The NTLM files (`--ntlm`) don't work. It must be on a local drive (`C:\HIBP\...`; in direct LDAP mode an absolute path in the container): network paths (`\\server\share`), `\\?\` and `\\.\` paths and network drives are refused, when saved and again before every read, since opening one would make the DC's computer account sign in to another machine. The file or folder, every folder above it and every range file must be plain local folders and files with no links: a path through any symbolic link, junction or mount point is refused without following it, even one that leads somewhere local. Let only administrators write to the folder |
| `AdminResets` | `Warn` | For every password an admin chooses for someone else: a reset, a new user, a copied user. `Warn` shows the admin what the password breaks and lets them use it anyway, for exactly what they were shown (anything new is warned about again; event 1303 records it); `Enforce` refuses it as for everyone else; `Off` leaves them to the domain's rules. Generated passwords follow the rules either way |

What is checked where:

- **In the browser, as you type** (the checklist under every new-password field): the length, names, repeated or consecutive
  characters, seasons with years and the strength meter, with the same code the broker uses, so the checklist and the broker
  agree. The banned words are never sent to the portal (the checklist says they're checked when you submit), and neither is
  anything about breaches.
- **On the broker, before the password goes to Active Directory:** every rule, banned words and breaches included. A password
  that breaks one is refused with the rules it breaks, and the checklist marks them until a different password is typed.
  Then Active Directory applies the domain's own policy as before.
- **When it's checked:** a password change checks the rules once the current password is proven and before anything
  changes, in the same bind on OpenLDAP (where every bind with an expired password uses up a ppolicy grace login), so only
  someone who knows the current password learns anything about the new one and the rules cost no extra bind. Forgotten passwords check after the reset was earned; a refused password keeps the reset for another
  try. Registration checks against the names the registrant typed (and the username they'd get if it's free) before
  anything is created, so the answer never depends on other accounts. Admin resets check after the admin and the target
  are, so nobody else hears about the rules; new and copied users check after everything else about them and before
  anything is created. The Generate buttons (reset dialog, New user wizard, Copy) make passwords that meet the domain's or
  the user's fine-grained rules and these, except the banned words and breaches, which the broker checks when the password
  is submitted like any other.
- **The strength meter** shows on every new-password field as guidance, whatever the policy says. It's a compact estimator in
  the style of Dropbox's zxcvbn: it finds what attackers try first (common passwords and words, the person's names, keyboard
  walks like `qwerty`, repeats, sequences, years and dates, with capitals and look-alikes), estimates the guesses each takes
  and scores 0 (very weak) to 4 (strong) at 10^3, 10^6, 10^8 and 10^10 guesses. Its word lists are short on purpose: the
  breach check is what catches real leaked passwords. `MinimumStrength` makes the broker refuse weaker ones too.
- If this section can't be used (a setting breaks its rules, or `policy.json` can't be read), **no new password is accepted**:
  password changes, recovery, registration, admin resets and new users are refused (event 1301) and the checklist says SHIP couldn't
  load the password rules. Accepting passwords without the rules you asked for would fail open. Signing in isn't affected.

Breached passwords and privacy:

- Online, the broker computes the password's SHA-1 hash and sends only its **first 5 characters** to
  `https://api.pwnedpasswords.com/range/`. The service answers with every breached hash starting with them (hundreds), and
  the broker looks for the rest of the hash in that answer itself (k-anonymity): neither the password nor its full hash
  leaves the DC. The `Add-Padding` header makes every answer about the same size, so the encrypted traffic doesn't hint at
  the prefix either. No API key is needed, and nothing is stored.
- The broker never logs or keeps the password, its hash or the prefix; events name the account and which rule failed.
- The DC needs outbound HTTPS to `api.pwnedpasswords.com` for `Online`. At most 8 checks run at once for everyone together,
  so a flood of anonymous attempts can't become a flood of requests.
- `Offline` keeps everything on the DC: download the corpus with `haveibeenpwned-downloader pwnedpasswords --single` (tens of gigabytes; or a folder of range files without `--single`),
  put it on the DC and set `OfflineFile`. The broker finds a hash with a binary search, reading a few kilobytes per check.
  Refresh it now and then; new breaches aren't in an old copy.
- **Test the breach check** in Settings looks up a password every breach list has, with the saved settings, so you can see
  the service answers or the file can be searched (event 1304).
- In [direct LDAP mode](ldap.md) the portal's container makes these checks, so `OfflineFile` is a path in the container.

### Recovery: forgotten passwords

Users enter their username, prove who they are, and choose a new password. How they prove it is decided by **recovery
profiles**: a code the broker emails to the account's recovery email (the `otherMailbox` attribute), [security
questions](#securityquestions-security-questions), a code from their [authenticator app](#authenticator-authenticator-apps),
or a combination. Out of the box there are no profiles and everyone uses the settings at the top of the section: an
emailed code, never for protected accounts. That's how recovery has always worked.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns password recovery on. Email codes also need [mail](#mail-sending-codes-and-notices) |
| `UsernameReminders` | `true` | "Forgot your username?" on the sign-in page (see [below](#forgotten-usernames)). Needs `Enabled` and mail |
| `AllowedOus` | `[]` (the whole domain) | Distinguished names of the OUs whose users may reset a forgotten password, sub-OUs included. Applies to every profile |
| `Profiles` | `[]` | Recovery profiles, tried in order; the first that matches an account is used (see below) |
| `EmailCode` | `Required` | For everyone no profile matches: `Off`, `Optional` or `Required` |
| `PushCode` | `Off` | For everyone no profile matches: a code sent to the push channel the user confirmed in My profile, `Off`, `Optional` or `Required`. Needs a channel turned on under [PushChannels](#pushchannels-codes-and-notices-on-the-phone) |
| `SecurityQuestions` | `Off` | For everyone no profile matches: `Off`, `Optional` or `Required` |
| `Authenticator` | `Off` | For everyone no profile matches: a code from an authenticator app (or a recovery code), `Off`, `Optional` or `Required`. Needs `Authenticator:Enabled` |
| `MinimumOptionalMethods` | `0` | Optional methods needed on top of the required ones (0 to 4). With no required method at least one is always needed. It can't be more than the methods set to `Optional` (Settings refuses that; a hand-written policy that does it lets nobody recover rather than ask for less) |
| `CorrectAnswersRequired` | `2` | How many of the questions asked must be answered right (out of `SecurityQuestions:QuestionsToAsk`) |
| `Allows` | `PasswordOrUnlock` | What a finished recovery may do: `PasswordOrUnlock` (choose a new password, or just unlock and keep it), `PasswordOnly`, or `UnlockOnly` (see [Just unlocking](#just-unlocking)) |
| `UnlockOnReset` | `true` | Clears a lockout when the password is reset. With `PasswordOrUnlock`, unlocking without a new password is offered only while this is on |
| `NotifyOnReset` | `true` | Tells the owner after a reset (an email to the recovery address, if there is one) or an unlock (the "account unlocked" [security notice](#notifications-security-notices-and-password-expiry-reminders)), so they notice one they didn't make |
| `RequireSetup` | `false` | Asks people to set recovery up after signing in (see [Setting up at sign-in](#setting-up-at-sign-in)) |
| `SetupSkips` | `3` | How many sign-ins may put it off (0 to 20) |
| `ReconfirmSetupYearly` | `true` | Asks once a year whether it's still right. Only used with `RequireSetup` |

Each profile has a `Name` (for the event log) and the same method settings (`EmailCode`, `PushCode`, `SecurityQuestions`,
`Authenticator`, `MinimumOptionalMethods`, `CorrectAnswersRequired`, `Allows`, `UnlockOnReset`, `NotifyOnReset`,
`RequireSetup`, `SetupSkips`, `ReconfirmSetupYearly`), plus who it's for:

| Profile setting | Default | Meaning |
|---|---|---|
| `Groups` | `[]` | Groups (sAMAccountName or distinguished name) whose members use the profile; nested membership counts |
| `Ous` | `[]` | OUs whose users use the profile, sub-OUs included. When both are set, an account has to match both |
| `AllowProtectedAccounts` | `false` | Lets protected accounts that match the profile's groups or OUs recover with it |

A profile with neither groups nor OUs matches everyone. Blank entries match nothing, so a list of only blank entries
matches no one (like `AllowedOus`). For example, to let kids recover with questions only and admins
with a code **and** their answers:

```json
"Recovery": {
  "Enabled": true,
  "Profiles": [
    { "Name": "Administrators", "Groups": [ "Domain Admins" ], "AllowProtectedAccounts": true,
      "EmailCode": "Required", "SecurityQuestions": "Required", "CorrectAnswersRequired": 2, "UnlockOnReset": true },
    { "Name": "Kids", "Ous": [ "OU=Kids,OU=People,DC=example,DC=com" ], "EmailCode": "Off", "SecurityQuestions": "Required" }
  ]
}
```

Set a user's recovery email in ADUC (Attribute Editor, `otherMailbox`) or with PowerShell:

```powershell
Set-ADUser jane.doe -Add @{ otherMailbox = 'jane@personal.example' }
```

#### Setting up at sign-in

With `RequireSetup` on for a profile, a person it applies to who couldn't recover with what they have now is stopped on a
**Set up account recovery** page after signing in (with a password or Microsoft). It lists the profile's methods, judged by
the same rules recovery uses. **Not now** works `SetupSkips` times (once per session); after that the session can only
open set-up, My profile, Change password, the admin and help desk pages and Settings (each still with its own access
check) until it's done. Signing out always works. An app that asks for a silent sign-in meanwhile is told
`interaction_required`, and any other sign-in request goes to the set-up page first and then on to the app. The skips come back once it's complete. With
`ReconfirmSetupYearly`, the same page asks once a year whether what's set up is still right.

Nobody is asked for something they can't do: recovery turned off, an account recovery never serves (such as an admin no
profile allows), or a required method that can't be set up here (no mail, a recovery email people can't edit, or security
questions, authenticator apps or push channels turned off; event 6121). This is a reminder, not an access check: if the
broker can't check it, sign-in goes on (event 6122). Silent sign-ins, a new sign-in an app asked for, and a home portal's
cards, pairing page and sign-in popup are never stopped. The skips and dates are kept in `recovery-setup.dat` in the broker's data folder (event 6120 if it can't be used).

#### Just unlocking

Someone who is locked out but knows their password doesn't need a new one. After the same proofs as a reset, SHIP offers
**Unlock my account** next to the new password fields (and only that when the profile is `UnlockOnly`). The broker clears
the lockout with its own rights and changes nothing else; the reset token is used up. The same accounts are eligible as for
a reset, so protected accounts need a profile that allows them. "Account locked?" on the sign-in page leads there. An
authenticator app kept in an attribute the account can write itself still doesn't count while the account is locked out.

#### Forgotten usernames

"Forgot your username?" on the sign-in page asks for a recovery email. The broker looks for accounts whose `otherMailbox`
has that address (at most 10 are read; with more, nobody gets one) and emails the username, and every name the account can sign in with, to it when
exactly **one** of them may use recovery: the same rules as a forgotten password (enabled, inside `AllowedOus`, protected
accounts only through a profile that allows them), a profile that uses email codes, and that address being the recovery
email codes go to (the first address in `otherMailbox`). Unknown and ineligible accounts get nothing. On a shared address,
nothing is sent when more than one account on it is eligible, or when SHIP can't decide on one of them (its groups
couldn't be read, or a profile's group couldn't be found or looked up) and a profile that uses email codes might apply to
it: that one might be a second account that may use recovery. Accounts known to be ineligible, and undecided ones that
no email-code profile could apply to whatever their groups turn out to be, don't stop the one eligible account's reminder.
The answer on screen is always the same ("If that address belongs to an account, we've sent the username to it"), after
the same minimum time as other recovery answers, and the mail goes out in the background. Limits: the portal's per-client
budget for recovery calls, recovery's per-account attempts, and at most 3 reminders per address per hour; past them nothing
is sent and the answer doesn't change. Events 6300 to 6304 say what happened and why.

**Admins.** Recovering an admin's password is the reason the broker exists: it resets the password on the DC, so no
domain admin credential ever sits in the portal. Protected accounts (`adminCount=1`, or a member, direct or nested, of
Administrators, Domain Admins, Enterprise Admins, Schema Admins, Account, Server, Print and Backup Operators, Replicator,
Key Admins, Enterprise Key Admins, Group Policy Creator Owners or the domain controller groups) are left out unless a
profile names them by group or OU **and** sets `AllowProtectedAccounts`. Other profiles, and the settings for everyone
else, are skipped for them. Give such a profile strong methods (a code and questions, both required). The built-in
Administrator, Guest and krbtgt accounts and disabled accounts can never use recovery, whatever the profiles say.

In Settings, **Forgotten passwords** checks each profile when you save it (at least one method on, at least one right
answer, and groups or OUs named before `AllowProtectedAccounts`), and **Check a user** shows which profile applies to a
username with the saved settings and whether that user has what it needs (a recovery email, security answers). Each
check is logged as event 6114.

How it's protected:

- **No account discovery.** Asking to start always gets the same answer after the same time, whether or not the account
  exists, may use recovery, has a recovery email or answers, and whichever profile it matches. The address is never shown,
  not even masked. The answer only says what the policy as a whole offers (whether any profile uses email codes, whether
  any can start with questions, whether any takes authenticator codes), never anything about the account.
- **Questions without telling who has them.** When a profile lets an account start with questions (its `EmailCode` isn't
  `Required`), asking for the questions always returns `SecurityQuestions:QuestionsToAsk` questions after the same time:
  the account's own when it can use them, otherwise decoys from the admin's list, picked with a key only the broker has
  from the name the way the directory resolves it, so the same name always gets the same ones whether or not the account
  exists. Lookups and decoys share one list of the directory's own suffixes (the AD DNS domain, the forest's alternate
  UPN suffixes and `Registration:UpnSuffix`): `jdoe`, `jdoe@<AD DNS domain>` and `jdoe@<UPN suffix>` count as the same
  name and get the same questions, and other spellings (`jdoe@other.example`) different ones, for real accounts and
  unknown names alike. The forest's suffixes are read once an hour; if they can't be read, the rest of the list is used
  (event 6118). When `name@<suffix>` is one account's UPN and another's username plus a known suffix, the UPN wins (as
  in Windows sign-in), and self-registration never creates a username whose `name@<suffix>` is already someone's UPN.
  Answers to decoys fail with the same message as wrong answers. When a profile requires the code, the account's
  questions only come back after a correct code, so its questions are never shown to someone who hasn't read its
  mailbox. The questions asked are also picked once per set of answers, so asking again can't be used to wait for easier
  ones. Two limits remain, and they're why admin profiles should require the code: an account whose UPN prefix differs
  from its username (UPN `jane@example.com` for `jane.doe`) answers `jane@example.com` with its own questions while
  `jane` gets decoys, and questions that aren't in the admin's list (users' own, or ones imported from PWM) can't be
  decoys. Put the questions you used in PWM in `SecurityQuestions:Questions`. If the answer key can't be read, every
  account gets questions picked without it (event 6117) until it can.
- **What a profile asks is checked by the broker.** A code or correct answers are remembered for that browser session and
  account for 15 minutes; the reset token is only issued once the profile is satisfied. Everything is checked again right
  before the reset, including the profile.
- **Codes:** 8 digits, valid 15 minutes, 5 wrong tries, one active code per account (a new request replaces it, at most once
  a minute). Codes only exist in the broker's memory, as keyed hashes. Restarting the broker cancels them.
- **Wrong answers:** each account gets `SecurityQuestions:MaxWrongAnswers` wrong tries before answers are refused for
  `SecurityQuestions:LockoutDuration`, right or wrong (with the same message, so the pause doesn't reveal the account). A
  try is reserved before the answers are checked, so parallel requests can't get around the limit. The recovery email, if
  there is one, is told once when a pause starts. This budget is separate from sign-in. A profile always needs at least
  one right answer, whatever `CorrectAnswersRequired` says.
- **Authenticator codes:** the portal offers "Use my authenticator app" to everyone when any profile takes it, and every
  refusal (unknown account, a profile without it, none set up, a wrong or used code, paused) gets the same answer after
  the same time (event 1215 says which). A code can be given before or after the emailed code; it never shows the
  account's questions on its own when the profile requires the emailed code. Recovery codes count too, once each. Wrong
  codes count against the account's own recovery budget (`Authenticator:MaxWrongCodes`), separate from sign-in, so
  strangers trying codes here can't lock the owner out of signing in. A try is reserved before the code is checked and only
  given back when nothing was decided (a right recovery code that couldn't be marked used). Every refused code is answered
  no sooner than the recovery floor; checking a code is cheap, so it doesn't wait for one of the answer-check slots.
- **Reset:** a satisfied profile gives the portal a reset token that works once, for 10 minutes, only in the browser
  session that proved it and only for that account. The token records what was proven to get it (the emailed code, how
  many answers were right, a code from the authenticator app), and the reset checks those proofs still satisfy the
  profile that matches the account then; if not, recovery starts over. Each account also gets at most 10 recovery attempts per 15 minutes,
  and each visitor 10 per 5 minutes on the portal; setting the new password also counts against the portal's per-visitor
  limit for password attempts (shared with sign-in and password changes).
- The broker sets the password with its own rights (over a signed and sealed LDAP connection), and the domain's length,
  complexity and history rules apply.
- Without mail, recovery still works for profiles that can be satisfied with security questions or an authenticator app alone.
- **Directory errors look like any other refusal.** If looking up the account, the groups the profiles name, or the
  stored answers or authenticator fails, the request gets the same answer after the same time as an ineligible account
  (decoy questions, no code), and events 6012, 6115, 6116 or 1219 record it. A failed group lookup refuses recovery rather
  than falling through to another profile that might ask for less, and so does a group that isn't in the directory: while
  a profile names one, accounts that profile (or one listed before it) would decide on can't recover, and event 6107 names
  the group. Settings refuses to save a profile with such a group, and **Check a user** says which group is missing.

### SecurityQuestions: security questions

Users set up their questions in **My profile** (choose from the admin's list, or write their own if allowed); recovery
profiles decide who may use them. Answers are never shown again, and changing them needs a recent sign-in.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Lets users set up security questions |
| `PromptAfterSignIn` | `false` | After signing in, users without enough answers see a reminder (they aren't blocked) |
| `SaveMaxSignInAge` | `00:15:00` | Saving answers needs a sign-in at most this old |
| `Questions` | eight common questions | The questions users choose from. Include the questions you used in PWM |
| `AllowCustomQuestions` | `false` | Lets users write their own questions |
| `QuestionsToSet` | `3` | How many questions each user answers |
| `QuestionsToAsk` | `2` | How many of them recovery asks (the same number for every account, so it never hints at a profile) |
| `MinimumAnswerLength` | `4` | Shortest answer when setting up |
| `MaximumAnswerLength` | `200` | Longest answer when setting up |
| `CaseInsensitive` | `true` | Ignores upper and lower case in answers saved from now on |
| `Storage` | `DirectoryAttribute` | `DirectoryAttribute`: an attribute on the user. `BrokerFiles`: encrypted files on this DC (in [direct LDAP mode](ldap.md), in the portal's key folder) |
| `Attribute` | `pwmResponseSet` | The attribute for `DirectoryAttribute` |
| `MaxWrongAnswers` | `5` | Wrong answers during recovery before answers are paused |
| `LockoutDuration` | `00:30:00` | How long answers are refused after that |

**Where answers are kept.**

- `DirectoryAttribute` (the default) keeps them in `pwmResponseSet`, where PWM keeps them, so the answers your users set
  up in PWM keep working. Users save their own answers with their own rights when AD allows it; otherwise the broker
  writes that one attribute, only on the user's own entry (event 6106). Admins clearing answers always use their own rights.
- `BrokerFiles` keeps them in `C:\ProgramData\SHIP Broker\responses\<SID>.bin`, each encrypted with DPAPI for this machine
  (plus SHIP's own entropy) and readable only by SYSTEM and Administrators, like the mail password. Nothing goes into AD,
  but the files aren't replicated or backed up with AD, and they don't follow you to another DC.

**PWM compatibility.** SHIP reads PWM's response sets (ldapchai's `0002#.#.#<ResponseSet ...>` values) and checks them
exactly like PWM: the answer is trimmed and, for case-insensitive sets, lower-cased the way Java does it; then
`PBKDF2_SHA512`, `PBKDF2_SHA256` and `PBKDF2` (PBKDF2 with HMAC-SHA512/256/1, the `salt` text as salt, `hashcount`
iterations, 192/128/64 bytes, base64), the older `SHA512_SALT`, `SHA256_SALT`, `SHA1_SALT`, `SHA1` and `MD5` digests, and
plain `TEXT`. PWM's `BCRYPT` and `SCRYPT` answers can't be checked; users with those set their questions up again.
So can users whose answers take more work to check than 1,500,000 PBKDF2-SHA512 iterations (PWM's `PBKDF2_SHA512` at
500,000 `hashcount` is the most; SHA-256 and SHA-1 count four iterations per `hashcount`).

**Timing and load.** The first time it's needed, the broker measures how long that hash takes on the DC. Every failed recovery answer
(unknown or ineligible account, answers paused, wrong answers) is then answered no sooner than checking `QuestionsToAsk`
answers of the most allowed cost would take there (with a margin), or the usual 3.5 seconds if that's longer, so the time
never tells an account that may use questions from one that can't. Refusals hash nothing; they just wait. Real answers
are checked in at most half as many slots as the DC has processors; when none frees up in time, the answers get the same
refusal at the same time and the try doesn't count against the account, so a flood of requests can neither keep the DC's
processors busy nor lock real users out. PWM's
own "required" and "random" rules are replaced by `QuestionsToAsk` and the profile's `CorrectAnswersRequired`.

**Better than PWM.** SHIP never writes PWM's format. It writes `ship1#` followed by the questions in clear and, for each
answer, `HMAC-SHA256(pepper, PBKDF2-SHA512(answer, random salt, 210,000 iterations))`. Answers are normalized first
(Unicode compatibility form, spaces collapsed, case folded), so "Elm  Street" and "elm street" match. The pepper is 32
random bytes in `C:\ProgramData\SHIP Broker\answer-pepper.bin`, created on first use and encrypted like the mail password,
so someone who can read the attribute (in a default AD every authenticated user can) can't test guesses offline. The
trade-off:

- Once a user saves answers in SHIP, **PWM can no longer check them**. That's fine because SHIP replaces PWM; don't run
  both for recovery. Answers still in PWM's format keep working in SHIP, and My profile (and the end of a recovery that
  used them) suggests saving them again.
- The pepper belongs to this DC. If it's lost (rebuilt DC, or the folder discarded as untrusted, event 3001), answers saved
  by SHIP stop working and users set them up again. Answers still in PWM's format aren't affected.

**Make the attribute confidential.** By default every authenticated user can read `pwmResponseSet`, which helps guessing
(PWM's hashes) and shows everyone's questions. Mark it confidential (bit 128 of `searchFlags`; PWM's schema sets `1`, so
use `129`). This needs Schema Admins:

```powershell
$schema = (Get-ADRootDSE).schemaNamingContext
Set-ADObject "CN=pwmResponseSet,$schema" -Replace @{ searchFlags = 129 }
```

Afterwards only accounts with full control or the "control access" right on the attribute can read it. The broker (SYSTEM
on the DC) still can. If PWM keeps running for a while, its proxy account needs that right too, for example
`dsacls "OU=People,DC=example,DC=com" /I:S /G "EXAMPLE\pwm-proxy:CA;pwmResponseSet;user"`.

In Settings, **Security questions** refuses asking more questions than users set up, a shortest answer longer than the
longest, or fewer listed questions than users must answer (unless they may write their own). **Check the answer key**
says whether the pepper exists on this DC and when it was created.

**Admins** see a "Questions set" or "Questions not set" chip on a user's page in the admin console, and can clear a user's
answers there (with a recent sign-in), for example when they forgot them.

### Authenticator: authenticator apps

Users set up an authenticator app (Microsoft Authenticator, Google Authenticator, 2FAS, a password manager: anything that
does time-based codes, RFC 6238) in **My profile** by scanning a QR code, or typing the key, and entering a code to
confirm. They get one-time **recovery codes** with it, for when their phone is lost. The policy decides whether signing in
asks for a code, and [recovery profiles](#recovery-forgotten-passwords) decide whether a code can reset a forgotten
password (`Authenticator` on the profile).

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Lets users set up an authenticator app, and turns on everything below |
| `SignIn` | `Optional` | Who signing in asks for a code: `Off` (never; authenticators are only for recovery), `Optional` (everyone who has set one up), `RequiredForAdmins` (and admins must set one up), `RequiredForEveryone` (everyone must) |
| `EnrollmentDeadline` | none | When one is required: until the end of this day (UTC, written `2027-03-31`), people without one still sign in with their password and are reminded on Home and in My profile; after it they set one up while signing in. Without a deadline they set it up at their next sign-in |
| `TrustEntraMfa` | `true` | Doesn't ask again after Sign in with Microsoft when the token shows Microsoft already asked for a second factor (`amr` contains `mfa`) |
| `SaveMaxSignInAge` | `00:15:00` | Setting one up, removing it and new recovery codes need a sign-in at most this old |
| `Issuer` | `SHIP` | The name the app shows next to the codes |
| `RecoveryCodes` | `10` | Recovery codes created with each authenticator (0 to 20; 0 turns them off) |
| `MaxWrongCodes` | `5` | Wrong codes per account before codes are refused for `LockoutDuration`. Sign-in and recovery count separately |
| `LockoutDuration` | `00:15:00` | How long codes are refused after too many wrong ones |
| `Storage` | `BrokerFiles` | `BrokerFiles`: encrypted files on this DC (in [direct LDAP mode](ldap.md), in the portal's key folder). `DirectoryAttribute`: an attribute on the user (not in direct LDAP mode) |
| `Attribute` | `pwmOtpSecret` | The attribute for `DirectoryAttribute` (PWM's, so authenticators set up in PWM keep working). Users must not be able to write it themselves (see below) |
| `PwmFormat` | `false` | With `DirectoryAttribute`: writes PWM's own format, so PWM can keep using authenticators set up in SHIP. The secret is then stored unencrypted |

"Admins" for `RequiredForAdmins` are members of `Admin:Group` and protected accounts (`adminCount=1`, or a member of a
protected group such as Domain Admins, nested included). If that can't be worked out, the account counts as an admin
(event 1217).

**Signing in.** After the password (or Microsoft) checks out, the broker doesn't issue a session yet: it hands the portal
a challenge, bound to that browser session and valid for 10 minutes, and the portal asks for the code. Only a right code
turns it into a session. When one is required and the account has none (after the deadline), the same page shows a QR
code to set one up, and the sign-in finishes with the first code from it; the recovery codes are shown once afterwards.
Each challenge allows 5 wrong codes, and the account `MaxWrongCodes` per `LockoutDuration`, after which right codes are
refused too (event 1207). A stored authenticator that can't be read, a store that can't be reached, or (with
`DirectoryAttribute`) an account that could change its own attribute refuses the sign-in (events 1208, 1218, 1212): it
never quietly skips the code. Signing in again for an action that needs a recent sign-in asks for
a code again.

How it's protected:

- **Each code works once.** A code (and any earlier one) can't be used again for that account, at sign-in or in recovery,
  even within its 90 seconds. Codes from one step either side of now are accepted, for phones whose clock is a little off.
  The record of used codes is kept in memory, so a broker restart reopens at most that 90-second window.
- **Recovery codes** are ten characters (about 50 bits), stored only as keyed hashes, and each is marked used in the store
  before it counts. Changes to one account's authenticator are made one at a time, each from what's stored at that
  moment, so codes used at the same time (or while new ones are made) can't undo each other.
- **The secret never leaves the broker after set-up.** The portal sees it only while it's being set up (the QR code is drawn
  on the portal, nothing is sent to another site), and never again; admins can't read it either.
- **Where it's kept.** `BrokerFiles` keeps each user's authenticator in `C:\ProgramData\SHIP Broker\authenticators\<SID>.bin`,
  encrypted with DPAPI for this machine (plus SHIP's own entropy) and readable only by SYSTEM and Administrators, around a
  value whose secret is encrypted again (AES-256-GCM) with the broker's own key, `authenticator-key.bin`, which is bound to
  the user's SID. `DirectoryAttribute` stores that same inner value (`shipotp1#...`) in the attribute, so someone who can
  read the attribute learns nothing they can use, and copying it onto another account doesn't work. Neither is
  replicated, so a rebuilt DC, or the folder discarded as untrusted (event 3001), loses them. What happens then:
  - **The key is lost but an account's value is still there** (in the attribute, or a file restored without the key): it
    can't be read, so that account's sign-ins are refused (event 1208) until an admin resets it.
  - **Nothing is stored for the account any more** (the files went with the folder): the broker can't tell that from
    someone who never set one up, so the portal remembers it. It keeps `authenticators.json` in its own config folder,
    a list of the accounts (SID and names, nothing secret) it saw the broker confirm with an authenticator: set up,
    asked for a code at sign-in, or reported in My profile; removing one or an admin's reset takes the account off. Every
    password and Microsoft sign-in carries the whole list (each SID as a short hash, up to 100,000 accounts; past that
    the portal says "too many" and every account the broker has nothing for is refused). The broker checks the account
    it resolved, whatever name or alias was typed, and refuses it when it has nothing for it but it's on the list
    (event 1208), whether the policy
    requires an authenticator or not, so it can neither sign in with just the password nor set up a new app with only
    the password. The user's page in the admin console says "Authenticator lost: this person can't sign in until you
    reset it" and offers **Reset authenticator app**; the reset works with nothing stored, is audited like any other
    (event 7001), and takes the account off the list, so the next sign-in goes through and the user sets one up again.
    If the admin console can't be used (for example no other admin can sign in), stop the portal, remove the account's
    entry (its `Sid`) from `authenticators.json` by hand, and start it again. The list can only make sign-in stricter: a wrong
    entry (or a hash collision, about one in 2^64) means a refusal, never a way in. An account the portal never saw with one (set up before this portal kept
    the list, and not used since) signs in with just its password where the policy allows that, and has to set one up
    where it requires one. If the portal's config folder is lost too, or `authenticators.json` can't be read (event
    1223; it's set aside as `authenticators.json.unreadable`), nothing is remembered.
  - **The key doesn't exist when the broker starts** while authenticator apps are on: event 1222, and a warning on the
    Authenticator app page in Settings until the broker restarts with a key. That's expected before anyone set one up;
    otherwise check who used one and reset them.

  **Check the authenticator key** in Settings says whether the key exists and since when. In
  [direct LDAP mode](ldap.md#authenticator-apps) the files and the key are in the portal's key folder (`/config/keys`)
  instead, and `DirectoryAttribute` is refused; the same applies when that folder is lost, and `authenticators.json`
  (in `/config`, outside `keys`) still remembers who had one unless the whole of `/config` is lost.
- **A set-up replaces only what it started from.** One set up while signing in (with just the password) is only ever the
  first: once the account has one, every other sign-in still waiting to set one up has to start over and give a code
  from it. One set up in My profile replaces only the authenticator stored when that set-up began; if it changed
  meanwhile (set up, replaced or removed in another browser), confirming is refused and the user starts again.
- **Changes need a recent sign-in** (`SaveMaxSignInAge`), so a session left open on a shared computer can't add someone
  else's phone. A required authenticator can't be removed in My profile, only replaced.
- **Admins** see an "Authenticator set", "No authenticator" or "Authenticator lost" chip on a user's page in the admin console and can reset it
  (with a recent sign-in, as the admin, event 7001), for example after a lost phone. The user then sets up a new one in My
  profile, or while signing in when one is required.

**PWM compatibility.** SHIP reads `pwmOtpSecret` the way PWM does (`AbstractOtpOperator.decomposeOtpAttribute`): PWM's JSON
(`OTPUserRecord`), an `otpauth://` URL, PAM text (the google-authenticator file format) or a bare base32 secret, all for
time-based codes (HMAC-SHA1, 6 digits, 30 seconds, as PWM). PWM's recovery codes keep working too: PWM stores them as
`hashCount` rounds of the `hashMethod` digest (SHA1 and 1000 by default) over the salt followed by the code, in base64, and
SHIP checks them the same way and marks them used in PWM's format. Without `PwmFormat`, an authenticator from PWM keeps
working in SHIP, and setting one up again (or new recovery codes) stores it in SHIP's encrypted format, which PWM can't
read. With `PwmFormat`, SHIP writes PWM's JSON (the secret in base32, recovery codes hashed like PWM with a new 32-character
salt), so PWM can still use it; turn it off once PWM is gone. Recovery codes are hashed exactly as SHIP shows them
(`abcde-fghij`), since PWM compares what is typed; SHIP accepts them with or without the dash. Counter-based (HOTP)
records and values PWM encrypted with its own key (`otp.secret.encrypt`) can't be read. Because SHIP can't tell such a
second factor from none, users with one can't sign in while signing in asks for codes (`SignIn` isn't `Off`), whether or
not one is required for them, until an admin resets them (event 1208 names each). Before you switch a directory PWM used
to `DirectoryAttribute`, check that PWM didn't encrypt `pwmOtpSecret`, or clear those values first.

**Make the attribute confidential** when you use `DirectoryAttribute` (and always while PWM's plain format is in it), the
same way as `pwmResponseSet` above: `Set-ADObject "CN=pwmOtpSecret,$schema" -Replace @{ searchFlags = 129 }`.

**Users must not be able to write the attribute.** Anyone with a user's password could otherwise bind to LDAP as them and
clear the attribute (so signing in stops asking for a code) or put in a secret of their own. So the broker writes a user's
authenticator itself, only on their own entry and only after SHIP checked them (a recent sign-in and a code from the new
secret, or a recovery code), and admins resetting one use their own rights. Before a sign-in that can ask for codes
(`SignIn` isn't `Off`), the broker checks, as the user, whether Active Directory lets them write the attribute
(`allowedAttributesEffective`); if it does, the sign-in is refused (event 1212) until you remove that permission. Password
recovery only uses an authenticator in the attribute after the same check passes, in either format: SHIP's own format
can't be made without the broker's key, but someone with the password could write back an older value of it (with
recovery codes it has since marked used, or an authenticator since replaced). That check is a logon as the user, which
Windows refuses for a locked-out account, so with `DirectoryAttribute` storage a locked-out user can't recover with their
authenticator (event 1219) until the lockout ends; `BrokerFiles` storage needs no such check. PWM's setup usually gives users (SELF) write
access to `pwmOtpSecret` so PWM can save it as them: remove it, and if PWM keeps running with `PwmFormat`, let PWM write it
with its proxy account instead. To see who can write it, check the attribute's permissions on your user OUs (for example
`dsacls "OU=People,DC=example,DC=com"` and look for `pwmOtpSecret`).

### Passkeys: passkeys

People add passkeys (WebAuthn: a phone, computer or security key that checks who's holding it) in **My profile**, name
them and remove them. At sign-in, after the password, one can stand in for the code from the authenticator app.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Lets people add passkeys |
| `SiteAddress` | none | The address people open SHIP at, such as `https://id.example.com`. `https` with a host name (not an IP address) and nothing after it; `http://localhost` works for development |
| `ChangeMaxSignInAge` | `00:15:00` | While **Confirm it's you** asks every time for people's own account security (the default), adding and removing a passkey need a sign-in at most this old |

- **The host name is part of every passkey.** Changing it later makes existing passkeys stop working: My profile says so,
  and people have to add them again.
- The broker makes each challenge (used once, five minutes, tied to the browser session), checks the answer against
  `SiteAddress` (never against anything the request says) and keeps only the public key. The device must check who's
  holding it (PIN, fingerprint or face). No attestation is asked for.
- Passkeys are kept by the account's objectGUID in `passkeys` in the broker's data folder (the portal's key folder in
  direct LDAP mode), one encrypted file per person, at most 10 each. Nothing goes into the directory.
- **An account that already has a second factor** (an authenticator app or a passkey) can only add one from a sign-in
  that proved a second factor, such as the code from the app. An account with none yet can add its first. Each passkey
  records whether it was added that way. Until passkeys work at sign-in, someone with no authenticator app can add just one.
- Passkeys are added and removed only in SHIP's own window. Inside a home portal's frame the list is read-only, with
  **Open in SHIP**.
- The owner gets a security notice when one is added or removed (`Notifications:AuthenticatorChanged`).
- **At sign-in.** When a sign-in waits for the authenticator code, the code page also offers **Use a passkey** if the
  account has one that counts. The broker makes the request (used once, tied to that waiting sign-in), checks the answer
  against `SiteAddress` and the stored public key, and refuses a counter that went backwards. The ticket's `amr` is
  `pwd`, `swk`, `mfa` (suite sign-in profile 1.3): never `hwk`, since no attestation is asked for. Wrong answers count
  with wrong codes: the same `Authenticator:MaxWrongCodes` pause for the account, and the same 5 tries per waiting sign-in.
  Inside a home portal's frame the page links to SHIP's own window instead, since browsers don't let a framed page use
  a passkey unless the host allows it.
- **Which passkeys count at sign-in:** only those added from a session that proved a second factor (an authenticator
  code, a recovery code, a passkey, or Microsoft's MFA where it's trusted). One added with just a password, as an
  account's first, never counts: whoever had only the password could have added it. My profile says which ones don't,
  and how to fix it (sign in with the code, remove it and add it again).
- **A passkey stands in for the code, it doesn't replace the app yet.** Passkeys are offered only where the sign-in asks
  for a code, so the account always has its recovery codes as well. An account with only passkeys signs in as it did
  before (with just the password, unless the policy requires an app).
- **Removing a passkey that counts at sign-in** needs a session that proved a second factor, besides the recent sign-in,
  so someone with only the password can't swap it for their own. Others can be removed with just the recent sign-in.
- **Admins and the helpdesk** can remove all of someone's passkeys from their page (**Remove passkeys**), for a lost phone
  or security key; the page shows how many they have. It needs a recent sign-in and Confirm it's you, like resetting an
  authenticator app. The helpdesk may do it where `Helpdesk:AllowResetAuthenticator` is on, after checking the caller as
  `ResetAuthenticatorVerification` says, and only where Active Directory lets the helpdesk user write `pwdLastSet` on the
  user (passkeys are always in SHIP's files). In direct LDAP mode an admin may only remove them inside
  `DirectLdap:AdminOus`. It works with passkeys turned off too, so stored ones can't come back, and it clears a file that
  can't be read. The owner gets a security notice. **Offboard** and **Lock down** remove them too.

### ProofOfWork: the bot check on public forms

SHIP's own bot check, with no CAPTCHA service and no puzzles: before **Create an account** and **Forgot password** go to the
broker (creating an account, sending a code), and before a sign-in (or a signed-out **Change an expired password**, which tries a password the same way) after recent failures, the browser proves it spent a
moment of work. It finds a number that, hashed with SHA-256 together with 16 random bytes from the portal, gives a hash
starting with a number of zero bits (the difficulty). Each extra bit doubles the work. People see "Checking your browser…"
with a progress bar for about a second, usually while they're still typing, and nothing at all once it's done. The page
needs JavaScript for it, and says so when it's off.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Asks for the check on self-registration and forgotten passwords, and on sign-in after failures |
| `BaseDifficulty` | `18` | Zero bits a solution needs normally, 10 to 26. 18 takes about a second on a phone and a fraction of that on a computer |
| `MaxDifficulty` | `22` | The most it asks for, 10 to 26 and at least `BaseDifficulty`. 22 is 16 times the normal work |
| `SignInAfterFailures` | `3` | Failed sign-ins in 15 minutes, from one address or for one username, before sign-in asks for the check too (0 asks on every sign-in). `EXAMPLE\jane`, `jane@example.com` and `jane` count as one username; a sign-in name whose part before the @ isn't the account's short name counts on its own (the address's count still applies) |

- The portal does the checking, so the settings live here with the other limits. It issues each challenge signed with a key
  kept in its data folder (`/config/bot-check/signing.key`, made on first use), bound to the form and the browser's
  address (as seen through the trusted reverse proxy), valid for 10 minutes and accepted once. Challenges handed out before
  the portal restarts stop working after it (the list of used answers is kept in memory only), so a page left open across a
  restart just runs the check again.
- The difficulty adapts: one address asking for more than 6 challenges in 10 minutes gets a bit more work for each doubling,
  so do all visitors together past 60 challenges a minute, and so does sign-in for every two failures past
  `SignInAfterFailures` from that address (with `0`, for every two failures), never above `MaxDifficulty`.
- It comes on top of the existing limits, never instead: the per-address limits in the portal, the broker's per-account
  limits and `Registration:MaxPerHour` all still apply. A missing, wrong, reused or expired answer is refused before the
  broker is asked, with the answer the form gives anyway (sign-in: "That username and password didn't work"; the others:
  "Something went wrong"), whatever the username.
- A `ProofOfWork` section that can't be used counts as its defaults, with the check on (never off), and doesn't stop
  signing in. If the portal can't reach the broker for these settings, it uses the defaults too. If the portal can't read
  or write its key, the forms that need the check refuse (event 1405) until it can.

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

### MailTemplates: the wording of SHIP's emails

Settings, **Emails**, lets you change the subject and the text of each email SHIP sends, password expiry reminders included, with a live preview and **Send me
a test** (it sends the saved wording, with sample values, to your own mail or recovery email). Anything you don't change
uses SHIP's own wording, and **Reset to default** goes back to it. Only the text changes: SHIP keeps its layout,
starts a paragraph at each blank line and shows a code (or the username in a reminder) large when it's alone in its
paragraph. It's not a template language: each `{Placeholder}` is replaced once with its value, values are HTML-encoded in
the HTML version, and a value that looks like a placeholder stays text.

| Setting | Default | Meaning |
|---|---|---|
| `PortalAddress` | none | **Obsolete.** Set [`Notifications:PortalAddress`](#notifications-security-notices-and-password-expiry-reminders) instead: every email's `{PortalAddress}` and "Wasn't me" link use it. A value here is only read while that one is empty (and only if it passes the same rules), so older settings keep working |
| `Templates` | `[]` | The changed emails, at most one entry each: `Mail` (which email, see below), `Subject` (up to 200 characters, one line) and `Body` (up to 4000 characters). An empty subject or body keeps SHIP's own |

Every email can use `{DisplayName}` (not the registration code, which has no account yet), `{Username}` and `{PortalAddress}`, plus its own:

| `Mail` | Sent | Its own placeholders |
|---|---|---|
| `RecoveryCode` | To the recovery email when a password reset starts | `{Code}` (required, never in the subject), `{ExpiresIn}` |
| `PasswordResetNotice` | After a forgotten password was reset | `{When}`, `{How}`, `{SecureLink}` |
| `WrongAnswersNotice` | When security answers are paused | `{WrongAnswers}`, `{PausedFor}`, `{SecureLink}` |
| `UsernameReminder` | From "Forgot your username?" | `{SignInNames}`; `{Username}` is required |
| `RecoveryEmailCode` | To confirm a new recovery email in My profile | `{Code}` (required, never in the subject), `{ExpiresIn}` |
| `RecoveryEmailChanged` | To the old recovery email after a change | `{When}`, `{Change}` (the sentence saying what changed), `{SecureLink}` |
| `RegistrationCode` | While creating an account | `{Code}` (required, never in the subject), `{ExpiresIn}`; no `{DisplayName}` or `{Username}` |
| `AdminPasswordReset` | After an admin reset a password | `{When}`, `{Admin}`, `{NextStep}`, `{SecureLink}` |
| `HelpdeskCode` | When the helpdesk checks who they're talking to | `{Helpdesk}` (their display name), `{Code}` (required, never in the subject), `{ExpiresIn}` |
| `HelpdeskLink` | When the helpdesk sends a link to choose a new password | `{Helpdesk}`, `{PasswordLink}` (required, never in the subject; a button in the HTML version when it's alone in its paragraph), `{ExpiresAt}` |
| `SecurityNotice` | Every [security notice](#notifications-security-notices-and-password-expiry-reminders) | `{When}`, `{Event}` (the default subject, such as "Your password was changed"), `{What}` (required: what happened, to which account, when, from where or by whom), `{Advice}`, `{ResetLink}` (the Forgot password link, for changes the owner made), `{ContactText}`, `{SecureLink}` |
| `StaleAccountWarning` | Before a [scheduled cleanup](#cleanup-stale-accounts) disables or moves an unused account | `{LastSignIn}` (such as "since 2026-08-01"), `{Action}` ("disabled" or "moved out of use"), `{ActsOn}` (required: the day, UTC), `{ContactText}` |
| `CleanupReport` | To `Cleanup:ReportTo` after each scheduled cleanup | `{When}`, `{Found}`, `{Summary}` (what the run did), `{ReviewLink}` (the report, a button in the HTML version); no `{DisplayName}` or `{Username}`, and never an account's name |
| `PasswordExpiryReminder` | Before a password expires, when [reminders](#notifications-security-notices-and-password-expiry-reminders) are on | `{When}` ("in 3 days", or "within a day"), `{Days}`, `{ExpiresOn}` (for example `2026-12-20 08:00 UTC`), `{ChangePasswordLink}` (required: the Change password page, a button in the HTML version when it's alone in its paragraph) |
| `RegistrationWaiting` | To `Registration.NotifyAddresses`, when a new account waits for approval | `{ReviewLink}` (the Pending accounts page) |
| `RegistrationApproved`, `RegistrationDeclined` | To the person's recovery email, when their account is approved or declined | see the preview in Settings, Emails |

`{PortalAddress}` and `{ResetLink}` become links in the HTML version (only `https://` and `http://` addresses), and a
paragraph whose placeholders are all empty this time (no contact line, say) is left out. `{SecureLink}` is the
["Wasn't me" link](#secureaccount-wasnt-me-links-and-signed-in-sessions), a link of the account's own that signs it out
of SHIP everywhere: alone in its paragraph (as in SHIP's own wording) it's a "Wasn't you? Secure your account" button,
and it's empty, so its paragraph is left out, while those links are off or there's no portal address. Remove it from an
email's wording to send that email without one. Reminder wording saved before under `Notifications` (`ReminderSubject`,
`ReminderText`, `ReminderHtml`) is no longer used: copy it here (`{Name}` is now `{DisplayName}`, `{Account}` is
`{Username}`, `{ChangePasswordUrl}` is `{ChangePasswordLink}` and `{PortalUrl}` is `{PortalAddress}`), and each reminder
run logs event 6222 while it's still there.

Unknown placeholders, braces that aren't a placeholder and a missing required one are refused when saving (and in a hand-edited policy.json, which then keeps the last good settings). If the
section can't be read at all, every email goes out with SHIP's own wording, so codes keep working; event 6312 says so with
the first email it affects (once, not with every email, until the section is usable again or refused for another reason).

### PushChannels: codes and notices on the phone

Besides email, SHIP can send recovery codes and security notices through a push service: **ntfy** (ntfy.sh or your own
server), **Gotify** (your own server), **Pushover**, **Telegram** (a bot) or **Signal** (through
[signal-cli-rest-api](https://github.com/bbernhard/signal-cli-rest-api)). Admins turn channels on here; users add their
own destination in **My profile, Sign-in & recovery** and confirm it with a code sent there before it counts (like a new
recovery email). Recovery profiles then decide who may reset a password with it (`PushCode`, "Code by push notification"),
and security notices (and the notice after a reset) also go there while `SecurityNotices` is on.

| Setting | Default | Meaning |
|---|---|---|
| `SecurityNotices` | `true` | Security notices and the notice after a password reset also go to the owner's confirmed channel. A changed channel itself is only told by email |
| `AllowPrivateNetwork` | `false` | Lets the ntfy, Gotify and Signal servers be on a private network (10.x, 172.16 to 31.x, 192.168.x, 100.64/10, fc00::/7), and only there over plain `http://` |
| `SaveMaxSignInAge` | `00:15:00` | Adding, changing or removing a destination needs a sign-in at most this old |
| `Storage` | `BrokerFiles` | Where confirmed destinations are kept: `BrokerFiles` (encrypted files, `push\<SID>.bin` in the broker's data folder, or `push` in the key folder in direct LDAP mode) or `DirectoryAttribute` (not in direct LDAP mode) |
| `Attribute` | none | The attribute for `DirectoryAttribute`: a single-valued string the broker can write, for example an unused `extensionAttribute`. Attributes SHIP decides with, secret attributes and the ones other features use (`pwmOtpSecret`, `pwmResponseSet`, `otherMailbox`, `mail`, `mobile`...) are refused, and so is the attribute `Authenticator:Attribute` or `SecurityQuestions:Attribute` names (those sections refuse this one in turn) |
| `NtfyEnabled`, `NtfyServer` | `false`, `https://ntfy.sh` | ntfy. Users make up a topic (at least 12 letters, digits, `-` or `_`) and subscribe to it in the ntfy app |
| `NtfyToken` | none | Write-only. An access token (`tk_...`) for a server that needs one to publish |
| `GotifyEnabled`, `GotifyServer` | `false`, none | Gotify. Users create an application on that server and enter its token (typed hidden, never shown again) |
| `PushoverEnabled`, `PushoverToken` | `false`, none | Pushover. The token (write-only) is your application's; users enter their 30-character user key |
| `TelegramEnabled`, `TelegramBotName`, `TelegramToken` | `false`, none, none | Telegram. The bot token from BotFather is write-only; the bot name is shown to users, who start a chat with it and enter their chat id |
| `SignalEnabled`, `SignalServer`, `SignalNumber` | `false`, none, none | Signal through signal-cli-rest-api: its address and the number registered there. Users enter their own number |

**Tokens** are stored like the [SMTP password](#6-mail-password): encrypted with DPAPI for the DC (or the portal's data
protection keys in direct LDAP mode), one file each (`push-ntfy-token.bin`, `push-pushover-token.bin`,
`push-telegram-token.bin`), never written to policy.json, never shown in Settings and never logged. Each is tied to the
server it was entered for: changing `NtfyServer` means entering the ntfy token again in the same save, and a token saved
for another server isn't sent (event 6422); one whose file can't be read isn't either (event 6424). Pushover and Telegram can't be turned on without their token, and their token can't be cleared while they're on.

**Where requests may go.** Only the servers set here, and the fixed `api.pushover.net` and `api.telegram.org`, never an
address a user typed: users only give a topic, key, chat id or number, each checked against the channel's format. Every
connection resolves the server's name itself and only connects to allowed addresses: loopback, link-local (such as
169.254.169.254), multicast and reserved addresses are always refused (for IPv6, only global unicast outside the special and
documentation blocks counts as public), private ones only with `AllowPrivateNetwork`, and plain `http://` only to a
private address. No proxy, no redirects, no reused connections; each request has 5 seconds to connect and 10 to finish,
and is tried once more after 2 seconds when there was no answer, a 5xx or a 429. A 4xx (a wrong token or user key) isn't
retried. The service's answer is never read beyond its status.

**Destinations** work like passwords in some services (anyone who knows an ntfy.sh topic can read it), so SHIP never shows
one in full (My profile shows `jor…` or `…a1b2`), never logs it, and stores it encrypted (AES-GCM with a key derived from
the broker's authenticator key) and tied to the account's SID: a value copied from another account, changed, or written
under another key counts as no destination (event 6406), so a user who can write the attribute can't plant one, only put
back one they once confirmed. A destination (and a confirmation code on its way) is also tied to the server it was confirmed on: after `NtfyServer`, `GotifyServer` or `SignalServer` changes, it isn't used and users confirm it again, so a Gotify token or an ntfy topic never goes to a server its owner didn't confirm. A destination that can't be read never counts: recovery treats the account like one without
a channel, notices skip it, and My profile asks to set it up again. So does one on a channel that was turned off (or can't send) since. Losing the authenticator key means users confirm their
channel again.

**Recovery.** On Forgot password, "Get a code on my phone instead" asks the broker to send the code to the account's
channel (`recovery.start` with `Via: push`). The answer and its timing are the same for every username, whether the account
exists, may use push codes, has a channel or which one; the code is sent in the background. A push code and an emailed code
are separate proofs: a profile can require both, and one can't stand in for the other. A push code is tied to the
destination it went to: once that's removed, replaced or its server changes, the code no longer works. If this section can't be used,
push codes count as off (recovery itself keeps working with the other methods).

### Notifications: security notices and password expiry reminders

The broker emails people about security changes to their account, and reminds them before their password expires. Both
need [mail](#mail-sending-codes-and-notices) (security notices can also go to the owner's [push channel](#pushchannels-codes-and-notices-on-the-phone)). Notices and reminders never contain a password, code, answer or the new value
of anything (a new phone number, say): only what happened, to which account, when, and from where (the IP address the
portal saw, for changes the owner made) or by whom (the admin's name, for changes an admin made, never the admin's address),
and what to do if it wasn't expected (change the password, reset it at the portal's Forgot password page, contact the
administrator, plus `ContactText`).

| Setting | Default | Meaning |
|---|---|---|
| `PortalAddress` | none | The address people use to reach SHIP, for the links in every email (`/password`, `/forgot`, "Wasn't me" links, helpdesk set-password links, `{PortalAddress}`). Must be `https` (`http` only for this computer). Reminders need it; without it notices have no link. While this section can't be used for another reason, the address as written still counts for those links when it passes these rules |
| `SendTo` | `RecoveryEmail` | Which address gets notices and reminders: `RecoveryEmail` (`otherMailbox`, the address recovery uses), `RecoveryEmailOrMail` (the account's `mail` when it has no recovery email), `Mail`, or `Both` |
| `ContactText` | none | One line added to every security notice, for example "Call the help desk on 555-0100." |
| `PasswordChanged` | `true` | The owner changed the password with the current one (Change password, also when it had expired) |
| `ContactChanged` | `true` | The recovery email or mobile phone was changed or removed in My profile. Not sent to a recovery email that was just set; the old one is told by `Profile:NotifyPreviousRecoveryEmail` |
| `AuthenticatorChanged` | `true` | An authenticator app was set up (in My profile or while signing in) or removed, an admin or the helpdesk reset it, or new recovery codes were made |
| `SecurityQuestionsChanged` | `true` | Security questions were saved in My profile, or an admin or the helpdesk cleared them |
| `AccountUnlocked` | `true` | An admin (in the console, or with a bulk action) or the helpdesk unlocked the account, or its owner unlocked it through [password recovery](#just-unlocking) |
| `PasswordReset` | `true` | The helpdesk reset the password (generated or typed), or the owner set one with a set-password link the helpdesk sent; the notice names the helpdesk user |
| `AccountLocked` | `true` | The directory locked the account after too many wrong passwords, from anywhere (Windows, a phone's saved password, SHIP). The broker looks for new lockouts every minute (`lockoutTime`; `pwdAccountLockedTime` on OpenLDAP), tells each account at most once an hour and never about lockouts from before it started. The message links to Forgot password, where the person may be able to get back in, as their recovery profile allows |
| `NewSignIn` | `true` | Someone signed in with a browser the portal hasn't seen the account in before. The portal remembers, in an encrypted cookie that lasts 400 days, hashes of the accounts that signed in with each browser (up to 20); clearing cookies makes a browser new again |
| `RemindersEnabled` | `false` | Sends password expiry reminders once a day. Needs `PortalAddress` and `ReminderOus` |
| `ReminderDays` | `[ "14", "7", "3", "1" ]` | How many days before expiry reminders go out (1 to 90, up to 10 of them). Each person gets each one at most once per password |
| `ReminderTime` | `"08:00"` | When the daily run starts, as hours:minutes on a 24-hour clock in the time zone of the DC (of the container in direct LDAP mode). If the broker was stopped then, the day's run starts when it starts again |
| `ReminderOus` | `[]` | The OUs whose users get reminders, sub-OUs included. At least one is needed: add the domain itself for everyone |
| `ReminderGroups` | `[]` | When set, only members of these groups (nested membership counts) get reminders. A group that can't be found stops every reminder (event 6212) instead of reminding people outside it; Settings refuses a name it can't find |
| `MaxRemindersPerRun` | `500` | The most reminders one run sends (1 to 5,000), soonest expiry first; the others wait for the next day |
| `RemindersPerMinute` | `30` | At most this many a minute (1 to 600), to spare the mail server |
| `ReminderSubject`, `ReminderText`, `ReminderHtml` | none | **Obsolete and no longer used.** Reminders are worded in [Settings, Emails](#mailtemplates-the-wording-of-ships-emails) (`PasswordExpiryReminder`), with a preview and a test. They're still read, so a policy.json that has them stays readable; while one holds anything but SHIP's old default, each reminder run logs event 6222 |

**Security notices** go out in the background: a change is saved and answered first, and the notice waits in the broker's
memory (up to 1,000; past that they're dropped, event 6203) until it's sent. The addresses are read with the broker's
rights by the account's SID. Each account and each address gets at most 10 security notices an hour, so repeated changes
can't flood a mailbox. A notice the mail server refuses is tried again after 1 and 5 minutes, then dropped (event 6202).
Anonymous flows tell nothing to whoever asked: the only notice they lead to is the one after a password reset through
recovery (`Recovery:NotifyOnReset`), which goes to the account's own recovery email and now also says which IP address the
reset came from. A reset by an admin is announced when the admin ticks "Send a notice" in the reset dialog (its receipt says a notice was asked for, never that it was sent or arrived); a reset by
the helpdesk follows `PasswordReset`, and a set-password link from the helpdesk tells the account's owner once it was
used, never whoever used it. While the
`Notifications` section can't be used, no security notices go out (event 6204); the changes themselves still work.

**Reminders** run once a day after `ReminderTime`, or when an admin chooses **Send reminders now** in Settings; **Preview
reminders** lists who would get one now (the first 50, addresses partly hidden) without sending anything. A run reads the
users in `ReminderOus` (at most 50,000 entries; event 6215 says when there were more) with the broker's rights, and sends
to those whose password expires within the largest of `ReminderDays`, using `msDS-UserPasswordExpiryTimeComputed`, so
fine-grained password policies count. It skips accounts that are disabled, built in, need a smart card, whose password
never expires or must be changed at the next sign-in anyway, whose dates can't be read, and anyone outside
`ReminderGroups` (or whose groups can't be read). Someone whose password expires in 5 days gets the 7-day reminder, then
the 3-day one, then the 1-day one; a new password starts over. Each reminder is tried 3 times (after 30 seconds and 2
minutes), and a run stops after 3 people in a row couldn't be sent one (event 6218); they're tried again on the next run.
`RemindersPerMinute` counts every email, retries and both addresses with `SendTo = Both` included. Each email is written
when it goes out, so `{When}` is current, and a password that expired while the run was waiting gets none. With
`SendTo = Both`, each address is on record separately: when only one got it, the other is tried again on the next run
(event 6221).

Which reminders went out is kept in `reminders.json` in the broker's data folder (SYSTEM and Administrators only; in
direct LDAP mode in `/config/keys`): account SIDs, when the password was set, the number of days and a short hash of each
address that got it, nothing else. Entries are dropped 100 days after their reminder. If that file can't be read, or isn't
one SHIP wrote (`sent` missing, for example), no reminders go out until it's fixed or deleted (event 6213), rather than
sending everyone every reminder again; deleting it means each person may get the reminder they already had once more. If it
can't be saved (event 6219), the broker keeps the record in memory and sends nothing more until it can save it, so a
failed save doesn't send the same reminders again.

In direct LDAP mode the portal runs the same background work. Active Directory and Samba give the expiry with fine-grained
policies counted; with OpenLDAP it comes from ppolicy (`pwdChangedTime` and the policy's `pwdMaxAge`), there's no smart card
flag, and an account whose expiry can't be told is left out.

### Profile: what users may change on their own entry

| Setting | Default | Meaning |
|---|---|---|
| `EditableAttributes` | `[ "otherMailbox", "mobile" ]` | Details users may edit on their own account. SHIP knows how to check `otherMailbox` (password reset email) and `mobile`; other names are ignored. `[]` turns editing off |
| `VerifyRecoveryEmail` | `Off` | `Required` emails a code to a new recovery email and saves it only once the code is entered in My profile (see [below](#confirming-a-new-recovery-email)). Removing the address needs no code. Needs mail; without it, users can't set a new one |
| `NotifyPreviousRecoveryEmail` | `true` | Emails the old recovery address when a user changes or removes it, so its owner notices a change they didn't make. Needs mail |
| `SaveMaxSignInAge` | `00:15:00` | Changing or removing the recovery email or mobile number needs a sign-in at most this old; older sessions are sent through sign-in first (event 5007). Sending and confirming the code for a new recovery email need it too. Photos don't |
| `PhotoEnabled` | `true` | Lets users set and remove their own photo (`jpegPhoto`, plus a 96x96 `thumbnailPhoto`) |
| `BrokerWritableAttributes` | `[ "otherMailbox", "mobile", "jpegPhoto", "thumbnailPhoto" ]` | Attributes the broker may write with its own rights when AD doesn't let the user write them. `[]` means users can only change what AD already lets them change |

Changes are always made as the signed-in user first, so AD's own permissions apply. Only when AD says the user may not
write an attribute, and it's on `BrokerWritableAttributes`, does the broker write it with its own rights, and only on that
user's own account. Events in the 5000 range record who changed which attributes (never the values).

#### Confirming a new recovery email

With `Profile:VerifyRecoveryEmail` or `Registration:VerifyRecoveryEmail` set to `Required`, a recovery email is only used
once its owner proves they read it: the broker emails a code to the **new** address (with the [mail settings](#mail-sending-codes-and-notices)
and the same one-time codes as password recovery), and the address is written, or the account created, only after the code
comes back. Mobile phone numbers aren't confirmed: SHIP has no way to send a text message yet.

- **Codes:** 8 digits, valid 15 minutes, 5 wrong tries, one active code per account, only in the broker's memory as
  keyed hashes. A code for a different address (a corrected typo) replaces it at once; the same address can be sent a
  new code once a minute, and asking sooner uses up nothing. A code works once, and only for the account (or, during
  registration, the browser session) and the exact address it was sent for: a code for one address can't save another.
- **Limits:** each account gets 5 codes per hour and each address 3 per hour, whoever asks, so SHIP can't be used to
  flood someone's mailbox. Self-registration codes also share `Registration:MaxPerHour` x 5 per hour for everyone.
- **My profile** writes the confirmed address the same way as any other change (as the user, then with the broker's
  rights if `BrokerWritableAttributes` allows). Saving a new address directly is refused while confirming is required.
- **Self-registration** asks for the code before anything is created. The answer to "send a code" is the same, after the
  same time, whether a code went out or an hourly limit held it back (only asking again for the same address within a
  minute, from the same browser, is told to wait), and a wrong, expired or foreign code always gets the same message. The confirmed address earns a proof that works for 30 minutes, in that browser session only, for that address
  only, and creates one account (a rejected password doesn't use it up).
- **The old address is told** (`Profile:NotifyPreviousRecoveryEmail`, on by default) when a recovery email is changed or
  removed in My profile, with the new address partly hidden (`j***@example.net`). Notices have their own limits of 5 per
  account and 3 per address per hour, so changing the address back and forth can't flood anyone's mailbox; past them the
  change is still saved, without a notice (event 5110).
- Events 5101 to 5116 record codes sent, refused and confirmed, and notices sent; they never contain codes or addresses.

### SecureAccount: "Wasn't me" links and signed-in sessions

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Security emails carry a "Wasn't me" link, and links work. `false` also stops links already sent from working. Links point to `Notifications:PortalAddress` (the address as written counts even while the rest of that section can't be used); without it emails go out with no link |
| `LinkLifetime` | `7.00:00:00` | How long a link works after the email was sent, 1 hour to 30 days. Shortening it applies to links already sent |

**Where you're signed in.** The portal keeps a list of signed-in sessions in its data folder (`sessions.json`, readable
only by the app, replaced in one step): the browser and system (simplified from the User-Agent, only fixed names such as
"Firefox on Android"), the address at sign-in, how they signed in (password, Microsoft, with or without the authenticator
app), when, and when last active. Sessions are named by a SHA-256 hash of the session id; the id itself is only in the
browser's encrypted cookie. The list survives a container restart, a session that's idle for 30 minutes or whose broker
ticket expired is dropped, each account keeps at most 20 (signing in again signs out its least recently used one) and the
portal at most 2,000. A list that can't be read starts empty, so everyone signs in again. A save that something else
blocks for a moment is tried again; if saving still fails after sessions ended, a marker of its own
(`sessions.json.ended`) tells the next start to ignore the file (as if it couldn't be read), or else the file is removed,
so a restart can't bring those sessions back (event 5221 if even that fails). The next save that works clears it.

- **My profile** shows the user's sessions with "This device" marked, a **Sign out** button for each other one and **Sign
  out everywhere else**.
- **Ending a session takes effect at once**, also in pages already open: their live connection sees it and goes to sign-in,
  and from then on the portal ignores anything that connection sends, so a browser that stays on the page can't keep using it.
  When all of an account's sessions end (a password change or reset, an admin, "Wasn't me", signing out everywhere else),
  a sign-in to it that was already under way (for example waiting for an authenticator code) can't finish either, nor set
  up an authenticator app (the code never reaches the broker): the
  portal remembers that moment for an hour, in the same file, and refuses sign-ins that started before it. A session list
  that can't be read refuses every sign-in that started before the portal did (also after a later restart, for that hour).
- **A password change** (My profile, or the change password page before signing in) ends every other session of the
  account; **a reset with Forgot password**, **by an admin** or **by the helpdesk** (a password it sets, or one set with
  its set-password link) ends all of them (an admin resetting their own in the console keeps the one they're using). So
  does a reset with Forgot password or by an admin whose answer never came back from the broker, or that only partly
  applied, since the password may be set (event 5220 for Forgot password). This covers changes made through SHIP: one made
  in ADUC isn't seen until the broker refuses the session's ticket.
- **The admin console** shows a user's SHIP sessions on their page, with **Sign out all sessions**. The broker checks it like
  any change to the user (the admin group, `Admin:AllowedNetworks`, protected accounts and a recent sign-in for them,
  never krbtgt) and records it (event 5200, and 7001); the portal then ends the sessions of the account the broker named,
  all of them: an admin doing it for their own account is signed out here too.

**"Wasn't me" links.** With [`Notifications:PortalAddress`](#notifications-security-notices-and-password-expiry-reminders)
set, security emails end with "Wasn't you? Secure your account" and a link to `/secure-account`: every security notice
(password changed, recovery email or phone changed, authenticator changes, security questions, unlock, new sign-in), and
the older notices too (a password reset by an admin or with Forgot password, the old recovery email told of a change,
security questions paused after wrong answers). Each message gets a link of its own. It's the `{SecureLink}` placeholder
of those emails, so its wording can be changed (or the link left out) in [Settings, Emails](#mailtemplates-the-wording-of-ships-emails).
The (obsolete) `MailTemplates:PortalAddress` still counts while `Notifications:PortalAddress` is empty. The token in it is made and checked only by the broker: AES-GCM under a key in
`secure-link-key.bin` in the broker's data folder (DPAPI, SYSTEM and Administrators only; in direct LDAP mode, the portal's
key folder), naming the account and the issue and expiry times. Nobody can read who it's for, and it works once: used links
are listed in `secure-links-used.json` until they expire (a list that can't be read refuses every link sent before that
moment). In case the first answer never reached the browser, for 5 minutes after its use the same link repeats it
(event 5207; remembered in memory only, so not after a broker restart). Opening the link only shows a page, since mail
scanners open links too. **Secure my account** signs the account out of SHIP everywhere, logs event 5201 (Critical, with
the account as its target, so it shows in its activity) and tells the person to change their password now, with links to
change it and to Forgot password. A link that is damaged, expired, already used or switched off always gets the same
answer, "This link can't be used", which names nobody. The page shares the sign-in form's per-address limit.

### Sessions: the session ticket key

| Setting | Default | Meaning |
|---|---|---|
| `PersistentKey` | `true` | Keep the key session tickets are signed with in a file, so restarting or upgrading the broker doesn't sign anyone out. `false` keeps it in the broker's memory only (every restart signs everyone out) and removes the file. Read when the service starts, so restart it after changing this. Not shown in Settings |

The broker signs every session ticket with a key only it has. It's kept in `ticket-key.bin` in
`C:\ProgramData\SHIP Broker`, encrypted with DPAPI for this machine plus SHIP's own entropy and readable only by SYSTEM and
Administrators, like `secure-link-key.bin`. In direct LDAP mode it's `ticket-key.bin` in the portal's key folder, readable
only by the app. The file holds the **current** key, which signs new tickets, and after a rotation the **previous** one,
which still verifies the tickets it signed until they expire (8 hours at most).

**Reset tokens and registration email proofs.** Forgot password's reset tokens (10 minutes) and registration's email
proofs (30 minutes) are signed with keys derived from it, so they survive a restart too, and each still works once: the
ones used are listed until they expire in `reset-tokens-used.bin` and `registration-proofs-used.bin` next to it (DPAPI,
SYSTEM and Administrators only; in direct LDAP mode in the portal's key folder, readable only by the app). The lists hold
only a hash of each token's ID and its expiry, at most 10,000 each. Checking and marking a token is one step under a lock
(`<list>.lock`, which goes away again), and each list is replaced in one step. Nothing is ever taken as unused when it
can't be known: a list that can't be opened refuses those tokens until it can (event 5235); one that can't be decrypted
(for example the data folder was restored on other hardware) or isn't such a list is started again and refuses every token
issued before that moment (5236), and so is one that went missing after tokens were issued (5239, or 5240 when a new token is
issued first; each list is made before the first token is issued); a use that can't be saved is refused (5237); and a full list refuses new uses until
older ones expire (5238). In each case the person asks for a new code. A host that keeps no such lists (the tests) mixes a
value that changes at every start into these keys instead, so there they still end at a restart.

**Rotating the key.** From PowerShell opened with **Run as administrator** on the DC:

```powershell
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" sessions rotate-key
```

It makes a new current key and keeps the old one as the previous key, so nobody is signed out: sessions signed before
keep working until they expire, and new ones use the new key. The running service picks it up within 5 seconds (event
5231); no restart is needed. It refuses while `policy.json` can't be used or says `PersistentKey` is `false`, and a service
that started that way (event 5234) keeps its key in memory and doesn't see the file until it restarts. **Running it a second time signs everyone out**, since the key the first rotation kept is
dropped: use that after a suspected compromise of the DC's data folder or a backup of it. Deleting
`ticket-key.bin` signs everyone out too (the service makes a new key within 5 seconds), and so does each restart with
`PersistentKey` set to `false`. Every change to the
file (creating it, rotating, setting a damaged one aside) happens under a lock (`ticket-key.bin.lock`, which goes away
again), and a new file is only ever created where none exists and then read back, so two processes never end up with two
different keys.

**When the file can't be used.** Nothing falls back to a weaker key:

- A file that can't be decrypted (for example the data folder was restored on other hardware) or isn't a key file is
  renamed to `ticket-key.bin.bad-<date>-<time>`, never overwritten, and a new key is made: everyone signs in again
  (event 5232, then 5230). Delete the `.bad-` file once you've looked at it.
- A file that can't be opened at all (its permissions were changed, or another program holds it) is left alone. A broker
  that already has the key keeps using it; one that's starting signs nobody in and accepts no session until the file
  can be read (event 5233, written once until it can). Fix the permissions or close the other program; nothing else is needed.
- If `policy.json` can't be read when the service starts, the key is kept in memory for that run (event 5234) and the file
  is left alone; the next start with a readable policy uses it again.

The first start of the version that brought this file makes the key (event 5230), so everyone signs in once after that
upgrade. Later upgrades and restarts keep everyone signed in.

**What a ticket records.** Besides the account, when it was issued and when the user last proved who they are, a ticket
records the account's objectGUID and how the user signed in as an ordered `amr` list (as in RFC 8176): `pwd` for the
password or Microsoft sign-in, `otp` for a code from the authenticator app (or a recovery code), `swk` for a passkey used
instead of that code, and `mfa` last when a second factor was proven, with when it was (`mfaAt`): a password and an
authenticator code is `pwd otp mfa`, a password and a passkey `pwd swk mfa`, and a
Microsoft sign-in that asked for MFA is `pwd mfa`, proven at its `auth_time`, as long as `Authenticator:TrustEntraMfa` trusts it (otherwise it's just `pwd`).
The portal keeps these with the session for later features (step-up for framed pages, an OIDC provider's `amr`, `acr` and
`auth_time`). When a code from the authenticator app finishes a sign-in whose password (or Microsoft authentication) was
at most 2 minutes old, the ticket also records that moment, which only the ID token's `auth_time` and `max_age` use.
Tickets from before that (`t1.`) are no longer accepted: they lived 8 hours, so anyone still holding one signs in again.

### Admin: the directory admin console

The console is off until you name the AD group whose members may use it. Its members sign in with their own accounts; the
built-in Administrator never can (see [Accounts that can't sign in](#accounts-that-cant-sign-in)), so make sure the group
has a named member.

| Setting | Default | Meaning |
|---|---|---|
| `Group` | none (console off) | sAMAccountName or distinguished name of the group. Nested membership counts |
| `AllowedNetworks` | `[]` (anywhere) | Address ranges (CIDR such as `192.168.1.0/24` or `fd00::/8`, starting at the range's first address; a single address counts too) the directory admin console, the helpdesk and Settings may be used from. Needs the portal's `Ship__Hosting__TrustedProxyNetworks` set to your reverse proxy's exact address. See "Only from your network" below |
| `ConfirmItsYou` | `true` | "Confirm it's you before sensitive changes", on or off. See [Confirm it's you](#confirm-its-you) |
| `ConfirmEveryHours` | `8` | With it on, how many hours (1 to 24) a sign-in counts for a group that follows the setting |
| `ConfirmPasswordResets`, `ConfirmAccountChanges`, `ConfirmHelpdesk`, `ConfirmFamily` | `Follow` | A group's own choice: `Follow`, `EveryTime` or `DontAsk` |
| `ConfirmProtectedAccounts`, `ConfirmTrustSettings`, `ConfirmTakeoverSettings`, `ConfirmSecrets`, `ConfirmAppSecrets`, `ConfirmAccountSecurity` | `EveryTime` | The same, for the groups that always asked |
| `ProtectedActionMaxSignInAge` | `00:15:00` | For a group set to `EveryTime`: how old a sign-in may be and still count. Older sessions are sent back through sign-in first |
| `AllowProtectedAccounts` | `true` | Set to `false` to refuse every change to protected accounts and groups (such as Domain Admins and its members) from the console |
| `AllowSelfChanges` | `false` | Lets an admin change their own account in a user's Account, Organization and All attributes tabs, even though it's protected and `AllowProtectedAccounts` is `false` (other protected accounts still follow `AllowProtectedAccounts`). Every such change needs a sign-in at most `ProtectedActionMaxSignInAge` old and is recorded (event 7602). The lockout guards below apply either way |
| `AllowAttributeEditing` | `true` | Lets admins change values in the All attributes tab. When `false` the tab only shows values |
| `ReadOnlyAttributes` | `[]` | Attributes (lDAPDisplayName) the All attributes tab shows but never changes, on top of the ones SHIP never edits |
| `HiddenAttributes` | `[]` | Attributes the group, computer and OU pages and the All attributes tab never read or show, for example ones holding personal data. Secrets are never read anyway (see below), and the LAPS and BitLocker Show buttons leave hidden attributes out too. The attributes SHIP decides with (`objectGUID`, `objectClass`, `objectSid`, `sAMAccountName`, `userAccountControl`, `adminCount`, `isCriticalSystemObject`, `allowedAttributes`, `allowedAttributesEffective`, `showInAdvancedViewOnly`, `pwdLastSet`, which decides whether a change would make an admin change a password they can't, and for deleted objects `isDeleted`, `isRecycled`, `lastKnownParent` and `msDS-LastKnownRDN`) can't be hidden. For the same reason, neither they nor `memberOf`, `member`, `primaryGroupID`, `distinguishedName` or `nTSecurityDescriptor` can be the `Attribute` of `SecurityQuestions` or `Authenticator` (whose attribute is never read here): that section is refused, and if `policy.json` names one anyway, the console reads nothing. Nor can that `Attribute` be one that holds another secret: passwords and keys (the never-read list below, apart from PWM's `pwmResponseSet` and `pwmOtpSecret`) or any LAPS (`msLAPS-*`, `ms-Mcs-AdmPwd*`), BitLocker (`msFVE-*`), KDS (`msKds-*`) or TPM (`msTPM-*`) attribute |
| `AllowLapsReveal` | `true` | Lets admins show a computer's LAPS password on its LAPS tab. Active Directory's permissions on the LAPS attributes still decide who can read it, and every time it's shown is recorded (event 7300). Set to `false` to remove the Show button everywhere |
| `AllowBitLockerReveal` | `true` | Lets admins show BitLocker recovery passwords on a computer's BitLocker tab and in Find a BitLocker recovery key, the same way (event 7301). Key IDs and dates are listed either way |
| `RevealMaxSignInAge` | `00:15:00` | While `ConfirmSecrets` is `EveryTime`: showing a LAPS password or a BitLocker recovery password needs a sign-in at most this old (1 minute to 8 hours) |

#### Confirm it's you

One switch (Settings, Directory admin) and one choice for each group of sensitive actions.

SHIP asks on the page: **Confirm it's you**, with a code from the person's authenticator app (or a recovery code), or their
password when they have no authenticator app. The broker checks it and records it for that session only; the same limits as
signing in apply. The window starts at a confirm, or at a sign-in where a second factor was entered. A sign-in without one
counts for five minutes only. A right password that has expired or must be changed counts as confirmed. When the broker
refuses a save because a confirm is due, the dialog opens and the save carries on once you confirm. Someone who signs in with Microsoft confirms by signing in there again, and that sign-in starts
the window. After the broker restarts, people are asked again.

| Choice | What it does |
|---|---|
| Follow the setting | On: asks once `ConfirmEveryHours` have passed since the window started, never past the session's end. Off: doesn't ask |
| Every time | One confirm per action: a confirm (or a sign-in) waits at most five minutes, the first action uses it up, and it then covers only the next 60 seconds (the requests of one save). Showing a LAPS password or a BitLocker key gets no 60 seconds: each one asks. Only reads on a fixed list (previews, lists, searches) never use a confirm up; nothing that shows a secret is on it. A bulk action, an import, or sending a code and entering it asks once. A confirm or sign-in must also be at most `ProtectedActionMaxSignInAge` old (LAPS and BitLocker: `RevealMaxSignInAge`; helpdesk and family actions: their `MaxSignInAge`; your own account security: the section's `SaveMaxSignInAge`) |
| Don't ask | Never asks |

Those `...MaxSignInAge` settings only matter for a group set to Every time, and only below five minutes, since an unused confirm never waits longer than that.

| Group | What's in it |
|---|---|
| Password resets | Setting another person's password from the console |
| Accounts, groups and other changes | Creating, moving, deleting, imports, bulk changes, password policies and ordinary settings |
| Admins and protected accounts | Protected accounts and groups (`adminCount=1`), your own account, accounts in the SHIP admin group, adding anyone to it or a group inside it, delegation, app accounts, invite links and Recycle Bin restores. Signing yourself out everywhere never asks |
| Who SHIP trusts | The Directory admin, Sign in with Microsoft, Dock, `OidcClients`, `DirectLdap`, `AuditForwarding` and `AdminAlerts` settings, unpairing and pairing |
| Settings that could take over an account | `Mail`, `MailTemplates`, `Notifications`, `PushChannels`, `Recovery`, `SecurityQuestions`, `Authenticator`, `Helpdesk`, `Family`, `Registration` and `Profile` |
| LAPS passwords and BitLocker keys | Showing them |
| App secrets and signing keys | OIDC client secrets and signing keys |
| Helpdesk actions, Family actions | The helpdesk's and parents' own actions |
| People's own account security | Their authenticator app, security questions, push channel, recovery email and mobile number |

- **Upgrading.** Every install starts with the switch on, 8 hours, and each group at its default, whatever it had before
  (the old `RequireFreshSignIn` setting is no longer read). Groups that follow the switch now go 8 hours instead of 15
  minutes. The groups that always asked still do. To turn asking off, use **Turn off for everything**.
- **Weakening** the switch, the hours, a group or an age limit needs a confirm or sign-in at most `ProtectedActionMaxSignInAge` old,
  whatever the choices say, and is recorded as a settings change (event 8001). Resetting the section to defaults counts too.
  The age limits are those of the Directory admin section and of Helpdesk, Family, Profile editing, Authenticator app, Security
  questions and Push channels. A settings or PWM import keeps what's stronger here (switch, hours, each group, each age limit),
  says so in the result, and records event 8013.
- **What asks whatever you choose:** choosing the admin group during setup, weakening the choices, and changing your password
  (which needs your current one).
- **What it doesn't change:** the second factor at sign-in, the audit log, and what apps that sign in with SHIP ask for with
  `max_age` or `prompt=login`.
- **In a home portal's frame** SHIP's own extra confirms (the Dock's step-up and click guard) work as before in every setting,
  and SHIP's dialog isn't used there yet: when a confirm is due, the person signs in again.

Being in the group only opens the console (and Settings). Every search, read and change runs as the signed-in admin, so each admin can do
exactly what Active Directory lets them do in ADUC. SHIP never changes `krbtgt`. Events in the 7000 range record every
change and refusal.

Besides users, the console has:

- **A tree of the domain** (OUs and containers, loaded a level at a time; Advanced shows what ADUC hides without Advanced
  Features, such as System) and each container's contents, a page at a time.
- **Groups:** search, details (scope and type decoded from `groupType`, email, notes, `managedBy`), members a page at a
  time (`member` is read in ranges, up to 5,000 values), member of, and adding or removing members from either side (a
  group's members, or the groups a user or computer is in). Adding changes each group in one LDAP modify that ignores
  members already there. Removing is strict, so SHIP knows exactly what it removed: the members the group's member list
  shows go in one modify that fails if one was removed meanwhile, and members it can't show (a hidden, unreadable, empty or
  longer list, since a list the admin can't read comes back empty) go one at a time, where one that isn't there is
  skipped. A change that went through for some members only (others taken out or put back again, or a removal that
  stopped part way) is reported as not done, and the group's members are read again. You can't remove yourself from the
  admin group here, or cut your only route into it through nested groups (see "Your own account"), and after any removal
  (here or in a bulk action) SHIP checks you're still in the admin group the way the DC works it out; if the membership
  you removed was how you were in it (a group you're in, nested in the admin group), SHIP puts back what it removed (and
  nothing else) and says so.
  Adding a user who must change their password at next sign-in (or whose `pwdLastSet` SHIP can't read) to a group, or
  removing one from it (here or in a bulk action), is checked afterwards: if they could change it before and might not now
  (the group is denied "Change password" on their account, the group was their only allow of it, or SHIP can't tell), or
  SHIP couldn't tell before and they now certainly can't, the change is taken back for them (taken out of the group
  again, or put back in it), since they couldn't sign in. An add is only taken back for someone the group's full member
  list showed wasn't in it, unless they could change it before and now certainly can't. Groups added or removed as
  members aren't followed into.
- **Computers:** search, details (DNS name, operating system and version, last logon, location, `managedBy`), member of,
  enable and disable (by swapping the exact `userAccountControl` value read, so a change made meanwhile is never undone).
- **OUs and containers:** contents, details, and whether they're protected from accidental deletion (read from the
  permissions; shown as unknown when the admin can't read them).
- **LAPS** (a computer's LAPS tab): when its Windows LAPS (`msLAPS-PasswordExpirationTime`) or legacy LAPS
  (`ms-Mcs-AdmPwdExpirationTime`) password expires, **Show password**, and **Expire now**. The password is only read when
  the admin clicks Show, as the admin, so the LAPS permissions in Active Directory (`Set-LapsADReadPasswordPermission`, or
  legacy LAPS's extended rights) decide. An encrypted Windows LAPS password (`msLAPS-EncryptedPassword`) is decrypted on
  the DC as the admin (DPAPI-NG, `NCryptUnprotectSecret` under S4U), so Windows only decrypts it for an authorized
  decryptor in the LAPS policy; otherwise SHIP shows the clear-text `msLAPS-Password`, otherwise legacy `ms-Mcs-AdmPwd`.
  When Windows won't decrypt it, the page says so and names `Get-LapsADPassword -Identity <computer> -AsPlainText`. The
  portal shows it masked until asked, with a copy button, drops it after 30 seconds and never stores it (the browser
  also removes it from the page after 30 seconds, and at once when the tab is hidden or left, even if its connection to
  the portal is gone; BitLocker recovery passwords work the same way); each reveal is
  event 7300 (who, which computer, which kind of LAPS). Expire now sets the expiry to the current time, like
  `Set-LapsADPasswordExpirationTime`, as the admin (`Set-LapsADResetPasswordPermission` decides), by removing the exact
  value read and adding the new one in one modify, so the computer sets a new password the next time it checks in
  (event 7302). If the computer changed in between, it's read and checked again (it may have become a domain controller)
  before trying again.
- **BitLocker** (a computer's BitLocker tab): the recovery keys stored under it (`msFVE-RecoveryInformation` objects, with
  the key ID and when it was backed up) and **Show recovery key** for each, read as the admin the same way (event 7301
  names the key ID). **Find a BitLocker recovery key** (Computers) finds keys anywhere in the domain by the first 8
  characters of the key ID, like ADUC's BitLocker Recovery Password Viewer, and lists them with their computer. A key is
  only shown for the computer it's stored under. Each search is recorded (event 7306), so it only runs when **Find** is
  pressed: opening the page's address with a key ID in it (`?id=`, a link, a bookmark, back or forward) fills it in and waits.
- Both need a sign-in at most `RevealMaxSignInAge` old to show anything, follow `AllowProtectedAccounts` for protected
  computers, and never show or change anything for domain controllers (their DSRM password included). In direct LDAP mode
  they aren't offered, like the rest of the computer pages.
- **All attributes** for any object: every attribute its classes allow (from the schema, with superclasses and auxiliary
  classes, plus `allowedAttributes`), set or not, decoded by syntax (SIDs, GUIDs, FILETIME and generalized times as dates,
  intervals, `userAccountControl`, `groupType`, `msDS-SupportedEncryptionTypes` and `sAMAccountType` as named flags, DN
  values as links, binary as hex). "Only ones I can change" uses `allowedAttributesEffective`, read as the admin. Edits wait
  as pending changes, are shown old against new, and are applied together in one LDAP modify as the admin: values to
  remove must still be there (otherwise nothing changes and the admin is asked to reload), and DN values to add are picked
  by objectGUID and looked up as the admin, never taken from the portal as text. A new `sAMAccountName` or
  `userPrincipalName` must be free, as Rename checks it (another account's UPN equal to name@suffix counts as taken). After
  admins change their own names, SHIP reads the object back as them under the new names; if it can't, it says the change
  was saved (`admin_saved_unreadable`) rather than that it failed. The schema is read once an hour. On the admin group
  (`Admin:Group`) `groupType` is never changed here or in bulk actions (a distribution group isn't in anyone's sign-in
  token), nor `sAMAccountName` while the policy names the group by it; nor is the type of any group the acting admin is
  in, directly or through other groups (their access may run through it; unknown counts as in).
- **A user's Account tab**, like ADUC's: "User must change password at next logon" (pwdLastSet 0, or -1 to clear it),
  "User cannot change password", "Password never expires", reversible encryption, disabled, smart card required, "Account
  is sensitive and cannot be delegated", "Do not require Kerberos preauthentication", Kerberos AES 128 and 256
  (msDS-SupportedEncryptionTypes), the account's expiry, logon hours and "Log on to". Details:
  - Account options are changed bit by bit: SHIP deletes the exact userAccountControl (or msDS-SupportedEncryptionTypes)
    value it just read and adds the new one in one modify, which Active Directory refuses if the value changed meanwhile;
    then it reads the account again, checks it again (critical, protected, recent sign-in) and retries, up to three times.
    Options someone else changed in between are kept. A userAccountControl SHIP can't read shows the account as disabled
    and locks the options. Expiry, logon
    hours and workstations are replaced only if they're still what the admin saw; otherwise the admin is asked to reload.
  - "User cannot change password" isn't the PASSWD_CANT_CHANGE bit (Active Directory ignores it): exactly like ADUC, SHIP
    denies the Change Password right to Everyone and SELF in the account's permissions (allowing it again to clear the
    option), touching only the account's own entries for that right. The admin needs permission to read and change the
    account's permissions; when they can't read them the option shows as unknown. Active Directory has no conditional
    write for permissions and replaces the whole DACL, so SHIP makes the change on a copy read right before writing, then
    reads it back; if its own entries aren't what it wrote (someone wrote over it at the same moment), it starts again from
    a fresh read, up to 3 times, and otherwise reports a conflict. A write it can't read back at all (the connection
    dropped, or the permissions became unreadable) was still made, so it's never reported as failed: the Account tab says
    the change was saved but couldn't be checked (`admin_saved_unreadable`) and reloads, and when allowing the password
    change again can't be checked, the other changes aren't made on top of it. Protecting a new object or OU from accidental deletion
    and clearing that protection write the same way. Allowing the user to change their password again is written before the attributes and denying it after them, so a failed permission change never leaves the user having to change a password they aren't allowed to change. The option
    shows as on when any entry denies Everyone, SELF, Authenticated Users, the user's own SID or one of their groups
    (tokenGroups, read with the broker's rights; when that can't be read the option shows as unknown) the right, inherited ones
    included, and that counts denies of all extended rights (no object type) and of full control too, or when no such
    entry allows it at all (Windows refuses what nothing allows); if clearing it would leave such an
    entry SHIP doesn't remove (an inherited one, one that also covers other rights, or one for Authenticated Users),
    nothing is written and the admin
    is told to use ADUC's Security tab, so the account is never left reading as unable to change its password.
  - SHIP never turns on "Use only Kerberos DES encryption types" (DES is broken and gone from current Windows); it can be
    turned off. "Must change" together with "Password never expires" (Windows ignores it) or with "Cannot change password"
    (the user couldn't sign in) is refused with an explanation, and so is "must change" when SHIP can't read the account's
    permissions; a password reset with "must change at next sign-in" is refused the same way (checked right before
    the reset, under the directory write lock: see "One change at a time"), an
    attribute edit that would start a must change (pwdLastSet to 0, or "Password never expires" off with one pending) is
    refused for a user who may not change their password, a new or copied user that would inherit a deny of changing its password is removed again rather than
    created having to change it, and while `pwdLastSet` can't be read (so a pending must change can't be
    seen) neither "Password never expires" is turned off nor "User cannot change password" turned on when changing the
    password is or may be denied. Reversible encryption and "no preauthentication" are allowed
    with a strong warning, and event 7401 records them, as it does turning off smart card required or "sensitive".
  - Logon hours are stored in UTC (bit 0 of the 21 bytes is Sunday 00:00 UTC); the grid shows them in the admin's time
    zone, as their browser reports it, and says so. Expiry is stored like ADUC does: the FILETIME of the midnight after the
    chosen day, in the admin's time zone. "Log on to" takes NetBIOS names (up to 15 characters, at most 64 computers).
  - Changing account options, AES support or "cannot change password" needs a recent sign-in. Admins change their own
    account's settings here only with `AllowSelfChanges` on (see "Your own account" below). `ReadOnlyAttributes` and `HiddenAttributes` apply (hide
    `logonHours` and the tab says it's hidden; make `nTSecurityDescriptor` read-only and "cannot change password" can't
    be changed), and `AllowAttributeEditing` doesn't: it's about the All attributes tab.
- **A user's Organization tab** (with ADUC's Telephones and Address tabs folded in): job title, department, company,
  office, manager (picked from the directory, or cleared), phone numbers (telephoneNumber, mobile, homePhone, pager, fax,
  ipPhone and their "other" lists), notes and the address. Changes are reviewed old against new and applied together in
  one modify as the admin, with the same checks as All attributes (values to remove must still be there; the manager is
  picked by objectGUID). A change that was made but can't be read back afterwards is reported as saved
  (`admin_saved_unreadable`), and the tab reloads. The country is shown; since c, co and countryCode belong together it's changed in All attributes.
  Direct reports are listed (directReports, as the admin can see them, up to 200). Like the Account tab it follows
  `ReadOnlyAttributes` and `HiddenAttributes`, not `AllowAttributeEditing`.
- **Resetting a password** shows the rules that apply to that user: their fine-grained password policy (msDS-ResultantPSO,
  read as the admin; by default only domain admins can read policies, so others see the domain's rules with a note), or
  the domain's. "Generate" makes a random password with the system's cryptographic generator that meets those rules; it's
  shown once more with a copy button after the reset, then never again. "Unlock" and "Must change at next sign-in" work as
  before. "Notify the user" emails the user's recovery email (the address password recovery uses, looked up with the
  broker's rights by SID and shown to the admin only partly hidden) that an admin, named, reset their password; the email
  never contains the password, uses the same hourly notice limits as recovery email changes, and a notice that can't be
  sent never stops the reset (events 7403 to 7406). It's offered only when mail is set up and the user has an address.

The Account and Organization tabs work as the admin (S4U), so like groups, computers and All attributes they aren't offered in
direct LDAP mode; the reset dialog's rules there are the domain's.

**Your own account.** SHIP recognizes the admin's own account by objectSid, or by objectGUID where the SID can't be read;
when neither can tell, the account counts as theirs, so the lockout guards below apply. With `AllowSelfChanges` off (the default), a user's Account tab is locked on the admin's own account
and All attributes doesn't change its `userAccountControl`, `accountExpires`, `userWorkstations` or `logonHours`; the
Organization tab and other attributes follow the usual rules (including `AllowProtectedAccounts`). With it on, all three
tabs may change the admin's own account even when it's protected and `AllowProtectedAccounts` is off; every change needs a
recent sign-in (`ProtectedActionMaxSignInAge`) and event 7602 records it. Either way SHIP never lets admins:

- disable their own account (the Disable button, the Account tab's "Account is disabled", or the disabled bit of
  `userAccountControl`), change its account type bits, delete it (or an OU it's in), or give it a `sAMAccountName` SHIP
  doesn't sign in (one ending with `$`), in All attributes or with Rename;
- take themselves out of the admin group, directly (Members) or by changing their own `primaryGroupID` (refused outright:
  the old primary group stops counting, and SHIP can't be sure they'd stay in the admin group), or through nested groups:
  removing a member from a group, removing a group from a group (on a group's page or as a bulk action), or deleting a
  group or an OU holding one, or changing the `groupType` of a group on the route (only security groups go in a token), is
  refused when the admin would no longer reach the admin group by any route SHIP can see. All attributes never changes the
  admin group's own `sAMAccountName` or `groupType`, and bulk actions never set either attribute.
  SHIP follows the admin's memberOf and primary group, then each security group's memberOf (distribution groups are never
  in a token, so they never count), as the admin, reading at most 500 objects; a deleted group, or anything inside a deleted
  OU, is named by objectGUID; when it can't tell (memberOf hidden or cut short, a group it can't read, too many groups, or
  no route visible at all) it refuses too. Like every change, these are checked and made one at a time (see "One change
  at a time" below), so another admin's change can't pull a route away between the check and the write, and no change can
  leave `Admin:Group` naming a group another admin just renamed, moved or deleted;
- make themselves change their password at next logon (pwdLastSet 0, turning off "Password never expires" while it's 0, or
  resetting their own password with "must change") while "cannot change password" is on, or while SHIP can't read it or
  pwdLastSet. Two saves (the Account tab, All attributes and resets) can't combine into a lockout: changes are made one
  at a time, each reading and checking the account again first.
- turn on "User cannot change password" for themselves without proof their password won't have to be changed ("Password
  never expires" on or turned on in the same change, or pwdLastSet set and `msDS-UserPasswordExpiryTimeComputed` exactly
  0x7FFFFFFFFFFFFFFF, AD's "never", in a change that doesn't also turn off "Smart card is required" or "Password never
  expires", either of which also makes AD say never; an expiry date, however far off, isn't enough), or turn off "Password
  never expires" while "cannot change password" is on or can't be read (the password could expire at once).

And it asks them to confirm, with the reason, before saving a change to their own account that could lock them out:
an expiry in the past, logon hours that allow no time (or not the current hour), any "Log on to" list (sign-ins to SHIP
happen on the domain controller, so Windows checks that list for them too), or turning on "Smart card is required" (which
gives the account a random password). The confirmation is recorded with the change in event 7602. Moving their own
account already needs confirming (see AdminLifecycle); the admin group is a group, so a move never takes anyone out of it.

**One change at a time.** The broker makes the changes that SHIP makes to the directory one at a time, whoever asks for
them: every change in the admin console (the Account, Organization and All attributes tabs, members, enable and disable,
unlock, password and authenticator resets, clearing security answers, LAPS expiry, creating, copying, renaming, moving,
deleting and clearing protection, restoring from the Recycle Bin, creating, changing, deleting and applying fine-grained
password policies, delegating control and taking it back, and applying an import), the helpdesk's changes (password resets, including one made with
a set-password link, unlocks, clearing security answers and authenticator resets), bulk actions, the disables and moves
of a scheduled stale account cleanup (when the broker stays busy, the rest wait for the next run), registration, saving
or resetting any Settings section, and the changes users make to their own account (My profile, including a confirmed
recovery email and the photo, security questions, setting up or removing an authenticator and new recovery codes, and a
forgotten-password reset, which waits only once its reset token checks out). Each one
waits for the one before it, then reads what it checks (the object, the destination, what's inside, the admin's routes
into the admin group, names already taken, whether the account may still use recovery, the policy) and writes, so two
changes can't each pass checks made before the other. A change that would wait longer than 30 seconds, half the time the
portal gives the request, or past the moment the broker stops accepting the request (its expiry plus the 2 minutes of
clock skew allowed) is refused with "SHIP is still making another change to the directory. Try again in a moment.", and so
is one whose request ran out while it waited, so a change never starts after the portal stopped waiting. A busy answer
changes nothing: a reset token or a one-time code is still there for another try. Reading (browsing, searching,
previews) never waits, and neither do signing in (with the recovery codes and authenticator set up along the way) and
changing a password with the current one: the directory checks that password itself, and anyone could otherwise hold up
every change by sending wrong ones. Changes made outside SHIP (ADUC, scripts) aren't ordered with SHIP's, but they're seen
by every check that runs after them.

**Only from your network.** With `AllowedNetworks` set, the directory admin console, the helpdesk, Settings (and the portal's own settings
pages, the logo upload, the PWM import and query downloads) only work from those ranges; sign-in, password changes,
forgotten passwords, registration, My profile, People and the helpdesk's set-password links keep working from anywhere. It needs the portal's
`Ship__Hosting__TrustedProxyNetworks` set explicitly to your reverse proxy's exact address, and it's checked twice:

- The portal only vouches for a browser's address when it can be sure of it. Without an explicit
  `TrustedProxyNetworks` it vouches for none: the default trusts every private range, which is fine for per-visitor limits
  but would let any computer on the LAN claim any address in X-Forwarded-For. With an explicit list, an address counts
  when the connection comes straight from the browser (not from a listed proxy, and with no X-Forwarded-For), or from a
  listed proxy that forwarded exactly one address. The connection's own address is recorded before the forwarded headers
  are read, so a header from anywhere else never counts. In a Blazor connection the address is the one seen when it
  connected, and again on every reconnect. Pages of the console and Settings show "The admin console is only available
  from your network" and nothing else, and helpdesk pages "The helpdesk is only available from your network".
- The broker checks what the portal sends with every admin, helpdesk and Settings request (`SessionRequest.ClientAddress`, and
  `NoTrustedProxies` when the portal has no explicit list) and refuses with `admin_outside_allowed_networks` when the
  address is missing or outside, or the portal trusts no proxy explicitly, after checking the user is an admin or on the helpdesk (so other
  people's errors don't change). It can only check what the portal reports: a portal someone took over could claim any
  address, so this narrows who can reach the console through a working portal rather than replacing the admin group and a
  recent sign-in. Refusals are event 7600, with the reason.

Settings refuses any list while the portal has no explicit `TrustedProxyNetworks` ("set Ship__Hosting__TrustedProxyNetworks
to your reverse proxy's exact address first"), a list that leaves out the address the admin saving it is using, and any
list when the portal couldn't vouch for that address (event 7601). If a list ever does lock everyone out, edit
`Admin:AllowedNetworks` in policy.json on the domain controller.

On Synology, publish the container's website port on the NAS itself only (`127.0.0.1:8091:8080` in the compose file), so
nothing reaches the container except through the reverse proxy, and set `Ship__Hosting__TrustedProxyNetworks__0` to the
exact address the proxy's requests come from, as a single address (`/32`, or `/128` for IPv6). To find it, open SHIP
through the proxy once and look in the container's log (`docker logs ship`) for event 7603, which names the address
requests with X-Forwarded-For arrive from while it isn't trusted; on Docker's default bridge it's usually `172.17.0.1`.
Don't list a whole network: everything in it could then claim any address.
What the console never does, whatever AD would allow:

- **Leave the domain.** Everything it shows, lists and changes is in the domain's own naming context. An object found by
  objectGUID or SID in the Configuration or Schema partitions, the DNS application partitions (`DomainDnsZones`,
  `ForestDnsZones`) or another domain reads as not found, and searches and the tree leave such objects out.

- **Read secrets.** `unicodePwd`, `userPassword`, `supplementalCredentials`, password history, trust and gMSA passwords,
  LAPS passwords (`ms-Mcs-AdmPwd`, `msLAPS-*`) and BitLocker keys (`msFVE-RecoveryPassword`, `msFVE-KeyPackage`) outside the
  LAPS and BitLocker tabs' audited Show buttons (the All attributes tab never reads them), the KDS root key that every gMSA
  password is derived from (`msKds-RootKeyData`), TPM owner
  information, Unix password hashes (`unixUserPassword`, `msSFU30Password`), private keys and roaming credentials
  (`userPKCS12`, `msPKI-CredentialRoamingTokens`, `msPKIDPAPIMasterKeys`, `msPKIAccountCredentials`), the security answers
  attribute (`pwmResponseSet` and `SecurityQuestions:Attribute`), the authenticator attribute (`pwmOtpSecret` and
  `Authenticator:Attribute`, whether or not authenticators are kept there now) and `HiddenAttributes` are never requested
  from the directory; they're listed but can't be edited. Authenticators kept in the broker's files aren't attributes, so
  the console can't reach them at all; only **Reset authenticator app** clears one. Permissions (`nTSecurityDescriptor`) and most constructed attributes aren't read there either (the Permissions tab reads owner and DACL on its own; see AdminDelegation below).
- **Edit identifiers or what AD keeps itself:** `objectClass`, `objectCategory`, `objectGUID`, `objectSid`, the name and
  RDN attribute (change those with **Rename**, below), `instanceType`, `whenCreated`, `uSN*`, `sAMAccountType`, `systemFlags`,
  constructed, system-only and back-link attributes (`memberOf` changes from the group's side), `member` (changed in the
  Members tab, where every member is checked), and binary, SID and DN-with-data values (shown only).
- **Change critical objects:** `krbtgt` accounts, domain controllers, the domain object, `AdminSDHolder`, and containers
  Windows marks as critical (Users, Builtin, Domain Controllers, System). Critical users and groups such as Administrator
  and Domain Admins are protected accounts instead: they follow `AllowProtectedAccounts` and need a recent sign-in.

A recent sign-in (`ProtectedActionMaxSignInAge`) is also needed for changes to the recovery email (`otherMailbox`) and `mobile`, `servicePrincipalName`, delegation
(`msDS-AllowedToDelegateTo`, `msDS-AllowedToActOnBehalfOfOtherIdentity`), `userAccountControl`, `sIDHistory`, `adminCount`,
`msDS-KeyCredentialLink`, `altSecurityIdentities`, `primaryGroupID`, `msDS-SupportedEncryptionTypes`, `dNSHostName`,
`msDS-AdditionalDnsHostName`, `scriptPath` and the sign-in names (`sAMAccountName`, `userPrincipalName`, as in Rename), and for adding or removing protected members or members of protected
groups. Events 7101 to 7103 record every change and refusal, naming the attributes but never their values.

**Creating objects.** The **New** menus (on the Users, Groups, Computers and Browse pages, and on every OU and container)
open a wizard for a user, group, OU, contact or computer account. Everything is created as the signed-in admin (S4U), so
Active Directory's permissions decide where each admin may create what; direct LDAP mode doesn't offer it.

- **Where:** an OU, an ordinary container (such as Users) or the domain itself. Nothing is created in system containers
  (System and anything under it, Builtin, LostAndFound, or anything ADUC only shows with Advanced Features), and OUs only go
  in the domain or another OU.
- **Names:** the wizard fills in the full name, sign-in name (`first.last`) and pre-Windows 2000 name the way ADUC does,
  and the sign-in name suffix is the AD DNS domain or one of the forest's UPN suffixes. Every name is checked as it's typed
  and again when creating: the sAMAccountName anywhere in the domain, including another account's implicit sign-in name
  (`name@<a suffix of the forest>`), the UPN (and, at one of those suffixes, another account's sAMAccountName before the @),
  the name in its container (whatever kind of object holds it there), and the email address against `mail` and `proxyAddresses`. This check runs with the broker's
  rights, so names held by objects the admin can't see still count; it only says which name is taken, never by what.
- **Users** need a recent sign-in, like a password reset. The account is added disabled, then gets its password (the
  domain's rules are shown as the admin types it), and only then its final flags (enabled or not, password never expires,
  must change at next sign-in; the last two can't be combined because Windows ignores "must change" then). If the domain
  refuses the password, or any step after the add fails, the account is deleted again, so no half-made account is left.
  Copy on a user's page creates its user with the same code (see AdminLifecycle below).
- **Groups** get their `groupType` from the scope (domain local, global, universal) and type (security, distribution), with
  their first members and `managedBy` in the same add. **OUs** are protected from accidental deletion unless the admin
  unticks it, with the entries ADUC adds: Everyone denied Delete and Delete subtree on the OU (if that fails the OU is
  removed again), and Everyone denied Delete all child objects on the OU it's in, since Active Directory lets that right on
  the parent delete an object whatever the object's own entries say. SHIP never changes the domain itself or system
  containers such as Users, so an OU created directly in one of those is only protected by its own entry, and the wizard
  says so (ticking the protection again in ADUC adds the other one). Both are written by reading the permissions and writing
  them back, as ADUC does. **Computers** are pre-staged as ADUC does it (`NAME$`, a workstation account that may join with a blank
  password); choosing one user or group who may join it isn't offered yet. **Contacts** get their names and email.
- **Groups to join** come last, each in its own change like the Member of tab (events 7101 and 7102). The same rules apply:
  protected groups and members need a recent sign-in and follow `AllowProtectedAccounts`. A group that refuses doesn't undo
  the new object; the wizard says which one.
- Events 7250 to 7258 record every creation and refusal, never a password or an attribute value.

#### Lock down and Offboard

Two actions on a user's page. Each step is one of the console's own changes, run as the admin with that change's checks
and events: disable (first; if it's refused nothing else happens), a random password that's never shown, reset the
authenticator app, clear security questions, remove the push channel, then for Offboard the groups and an optional move.
The portal then signs the account out of SHIP everywhere. They always need a recent sign-in, even with fresh sign-ins
turned off, and can't be used on your own account. Event 7020 sums up what was done; a step that fails is shown and the
others still run.

Removed groups are first recorded in SHIP's own `offboard.json` (the broker's data folder, or the key folder in direct
LDAP mode), so nobody who can edit the account in the directory can change the list. If it can't be written, no group is
removed. Only the groups shown on screen are removed. **Add them back** adds them through the same membership change,
checked again at that moment: protected groups (`adminCount` or a built-in privileged group), the admin group and help
desk groups are never added back this way, and what couldn't be added stays recorded. Moving in a portal's frame and
setting a password there follow the same limits as the console's own buttons. They need the broker on a domain
controller; direct LDAP mode and the Linux broker offer neither group removal nor the move.

#### Invite links

**Invite link** on a user's page (and after **New user**) shows a one-time link and QR code to hand to them. They choose
their own password, and their next sign-in sets up an authenticator app (when `Authenticator` is on, even where the
policy doesn't require one; the broker remembers this for 7 days, in `invites.json`).

- It works once, for 24 hours, and ends on a broker restart, when a newer link is made, when their password changes, or
  when an admin or the helpdesk resets it, or an admin presses **End invite link** on their page. Their current password
  keeps working until they use it.
- The password is set as the admin who made the link, after checking again that they're still an admin and the account
  is enabled and may be invited. Disabled accounts and your own can't be, nor can the accounts the helpdesk never changes:
  protected accounts and members of privileged groups, SHIP admins, helpdesk members, app accounts and built-in
  accounts. Nor can an account whose directory doesn't say when its password last changed.
- Making one always needs a recent sign-in. Events 7022 (made), 7023 (refused), 7025 (cancelled) and 7026 (used).
- The link points to `Notifications:PortalAddress`, or without one to the address the admin is on.

The helpdesk's **Show a link or QR code here** is the same link under the helpdesk's own rules (its caller check, scope
and `SetPasswordLinkLifetime`; offered when `AllowSetPasswordLink` and `AllowGeneratedPassword` are both on).

### AdminTemplates: object templates

Named templates the **New** wizards offer, one list for every kind of object. A template only fills in defaults: the object
is still created as the admin, and the wizard still checks every name.

| Setting | Default | Meaning |
|---|---|---|
| `Templates` | `[]` | The templates, in the order the wizard offers them. Each one has the settings below |
| `Templates[].Name` | `Template` | Shown in the wizard and the event log; each name once |
| `Templates[].Kind` | `User` | What it creates: `User`, `Group`, `OrganizationalUnit`, `Contact` or `Computer` |
| `Templates[].DefaultOu` | none | Distinguished name of the OU or container new objects go to, unless the admin picks another |
| `Templates[].Attributes` | `[]` | `{ "Attribute": "department", "Value": "Sales" }` pairs set on every object made from it. Only plain descriptive attributes are allowed: for users and contacts `description`, `title`, `department`, `company`, `division`, `physicalDeliveryOfficeName`, `telephoneNumber`, `facsimileTelephoneNumber`, `wWWHomePage`, `info`, `streetAddress`, `postOfficeBox`, `l`, `st`, `postalCode`, `c`, `co` (and `employeeType` for users); for groups `description`, `info`, `wWWHomePage`; for OUs `description`, `street`, `l`, `st`, `postalCode`, `c`, `co`; for computers `description`, `location` |
| `Templates[].Groups` | `[]` | Groups (sAMAccountName or distinguished name) new objects join. Not for OUs |
| `Templates[].UpnSuffix` | the AD DNS domain | Users: the sign-in name suffix the wizard picks first. It must be one of the forest's |
| `Templates[].MustChangePassword` | `true` | Users: tick "must change the password at next sign-in" |
| `Templates[].PasswordNeverExpires` | `false` | Users: tick "password never expires" (not together with `MustChangePassword`) |
| `Templates[].Disabled` | `false` | Users: create the account disabled |
| `Templates[].GroupScope` | `Global` | Groups: `Global`, `DomainLocal` or `Universal` |
| `Templates[].SecurityGroup` | `true` | Groups: security group (`true`) or distribution group (`false`) |

- Templates are checked three times. Their own rules when the file is read and when Settings saves them (an attribute that
  isn't on the list, a name used twice, groups on an OU template, a suffix on anything but a user template). Against the
  directory, as the admin saving them, before Settings writes them: the default OU and every group must resolve to exactly
  one object of the right kind, every value must fit its attribute's syntax and range in the schema and be an attribute
  that kind of object has, and the suffix must be the forest's. And all of that again every time a template is offered or
  used, since the directory can change: a template whose OU or group no longer resolves can't be used (event 7256), and
  never falls back to anything else.
- Its groups are always joined: the wizard shows them, but an admin can't drop them from a template's object. Its values
  are set in the same add as the object; a description typed in the wizard wins over the template's.
- If the section breaks its rules when the service starts, only templates are unavailable: the wizard says so, and objects
  can still be created without one.

### Queries: saved queries and bulk actions

The **Queries** page of the admin console finds what needs attention, exports it as CSV, and changes many objects at once.
It's on whenever the console is (it needs the broker: direct LDAP mode doesn't offer it, like groups and computers).

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Shows the Queries page. When `false`, every query and bulk request is refused |
| `MaxResults` | `5000` | The most objects one query looks at (100 to 20,000). When more match, the results stop there and say so |
| `AllowBulkActions` | `true` | Lets admins change many objects at once from query results |
| `MaxBulkObjects` | `500` | The most objects one bulk action changes (1 to 1,000), counted once duplicates are gone |
| `BulkAttributes` | `description`, `title`, `department`, `company`, `physicalDeliveryOfficeName` | Attributes the "Set an attribute" action may write, as text. Attributes SHIP never edits, secrets, links (`member`, `manager`, `managedBy`), the recovery email (`otherMailbox`, which would send many accounts' password resets elsewhere at once) and anything that changes how an account signs in (`userPrincipalName`, account flags, delegation, SPNs, `accountExpires`, `logonHours`, `userWorkstations`, `lockoutTime`, `pwdLastSet`, home folder and profile paths, and the attributes that need a recent sign-in in the All attributes tab) are refused |

**Queries.** The built-in pack covers locked-out users, disabled users, passwords expiring within N days (using each
account's own password policy, `msDS-UserPasswordExpiryTimeComputed`, or the domain's maximum age where that can't be read),
passwords that never expire, users who never signed in, inactive users and computers (`lastLogonTimestamp`, which only
replicates every 9 to 14 days, so the shortest window is 15 days), `adminCount=1`, Kerberoastable users (user accounts
with an SPN), AS-REP roastable users (no Kerberos pre-authentication), unconstrained delegation (domain controllers left
out), password not required, reversible encryption, empty groups, groups without `managedBy`, and computers by operating
system or on one without security updates. Each explains why it matters. Admins can also build queries from allow-listed
attributes (name, email, job title, department, operating system, account flags, group membership including nested groups,
dates as "more than N days ago" and the like), combine conditions with all/any groups, and save them for themselves or
shared with every admin.

- The portal only ever names a query (a built-in ID or a saved query's ID) with its parameters, or sends a definition made of
  allow-listed parts. The broker builds every LDAP filter itself, checks each value (types, ranges, no control characters)
  and escapes it; groups are named by objectGUID and looked up as the admin. No filter or DN from the portal is used.
- Queries run as the signed-in admin (S4U), so Active Directory decides what each admin finds. Attributes the `Admin`
  policy hides (`HiddenAttributes`) are never read, and a query that would compare one is refused, so it can't reveal values.
- Results are paged, sorted by name and counted after narrowing. CSV downloads quote every cell and put an apostrophe before
  cells that start with `=`, `+`, `-`, `@`, a tab, a carriage return or a line feed, so a spreadsheet never runs a value as a formula.
  The broker runs an export once and sends it in parts of about a million characters each (a channel message holds at
  most 16 MiB), keeping the rest for 5 minutes for the admin who started it; the portal writes the file as the parts
  arrive and cuts the download off if one is missing. When more objects match than `MaxResults`, or some matches are left
  out because their objectGUID can't be read, the file's name ends in `-incomplete`, as the page warns. "Select all" gets only the objects, up to `MaxBulkObjects`. A query
  from the builder can be longer than a URL may be, so its download link carries a random token the portal keeps for 30
  minutes for the admin it was made for, made (or renewed) each time Export CSV is clicked; built-in and saved queries
  keep plain links. Like every download in the console (Activity, stale accounts, cleanup reports, Reports, Export…), it's
  a form post with the page's antiforgery token, never a GET: another page can make a signed-in admin's browser open any
  address, and downloads make the broker work and are often recorded (7501, 7656, 7680). Opening a download's address
  downloads nothing.
- Saved queries are kept in `queries.json` in the broker's data folder (SYSTEM and Administrators only), written in one step.
  Personal ones are only visible to the admin who saved them; shared ones can be changed or deleted by any admin, but only
  the one who saved it can make it personal again. A file that can't be read is reported (event 7355) and never written over.

**Bulk actions** (enable, disable, unlock, add to or remove from a group, move to an OU, set an allow-listed attribute,
expire the LAPS password; on the Stale accounts page also add a note to the description and delete, see
[Cleanup](#cleanup-stale-accounts)) always start with a dry run that lists, for each object, what would change, what's already
that way, and what's skipped and why. Applying then needs that preview, from the same admin, within 30 minutes. The
selection belongs to one run of one query: running another query, changing a parameter or running it again empties it
(another page of the same results keeps it), and while results load nothing can be selected or changed, so rows still on
screen from before never end up in a bulk action. A parameter changed in the form but not run yet pauses selecting,
changing and exporting until Run (or Revert), and the page says which value the rows are for. The Users list offers the
same bulk actions for users selected on the page shown (a new search or page empties the selection), next to links to the
built-in locked-out, disabled and inactive users queries, which look across the whole directory. Setting an attribute skips objects where it has several values (or
more than SHIP reads), and leaves any whose value changed after the preview, so only what the admin saw is replaced:

- Every bulk request needs a recent sign-in (`Admin:ProtectedActionMaxSignInAge`) and runs as the admin, so Active
  Directory's permissions apply; the preview also checks `allowedAttributesEffective` to show what the admin can't change.
- The console's rules apply to every object: SHIP never changes critical objects (krbtgt, domain controllers, system
  containers), protected accounts follow `Admin:AllowProtectedAccounts`, and admins can't disable themselves or remove
  themselves from the admin group. Primary group memberships, which Windows doesn't list, are recognized.
- Moving runs the console's Move (see AdminLifecycle below) on each object, with its rules: never into System or Domain
  Controllers, objects protected from accidental deletion stay put, and so do the admin group when `Admin:Group` names it
  by DN. At most `AdminLifecycle:MaxBulkMove` objects move at once, counted after the preview, and if that section can't be
  used, bulk moves are refused like Move. The admin's own account is skipped: Move on its page asks them to confirm.
- Each object is read and checked again as it's applied, so a change made since the preview is respected. Account flags are
  changed by removing the exact value read and adding the new one, so a change someone else made meanwhile is never undone.
  One object failing doesn't stop the rest; each one's result is shown and logged, and every plan ends with one summary event.
- Expiring LAPS passwords runs the LAPS tab's Expire now on each computer (Windows LAPS, legacy LAPS or both), so each
  one is also recorded as event 7302. Computers LAPS doesn't manage (no expiry set, or the admin can't read it) are skipped
  in the preview.

If the `Queries` section can't be used, every query and bulk request is refused (event 2006); the rest of the console keeps
working.

### ImportExport: import and export

The Users, Groups and Computers lists and every query's results have an **Export…** button (beside a query's own **Export CSV**, it reads
**Choose columns or format…**), and the console has an
**Import** page that creates users or changes existing users, groups, computers and contacts from a CSV file. Both need
the broker (direct LDAP mode doesn't offer them) and run as the signed-in admin, so Active Directory decides what each admin
can read and change.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Shows Import and the Export buttons. When `false`, every import and export request is refused |
| `MaxRows` | `500` | The most rows one import may have (1 to 2,000). Every row is read and checked in the preview |
| `AllowPasswordColumn` | `false` | Lets an import take new users' passwords from a column of the file. Off, every new user gets a generated password |
| `Attributes` | `givenName`, `sn`, `initials`, `displayName`, `description`, `title`, `department`, `company`, `division`, `physicalDeliveryOfficeName`, `telephoneNumber`, `mobile`, `mail`, `streetAddress`, `l`, `st`, `postalCode`, `employeeID`, `employeeNumber`, `info`, `wWWHomePage` | Attributes an import may set, besides a new user's names. What bulk actions may never set can't be listed either (sign-in names, account flags, delegation, SPNs, links such as `manager`, the recovery email, the attributes that need a recent sign-in), nor `cn` or `name` |
| `MaxExportRows` | `5000` | The most objects one export holds (100 to 20,000). When more match, the file stops there and its name ends in `-incomplete` |
| `AllowedObjectTypes` | `User`, `Group`, `Computer`, `Contact` | The kinds of object export and import cover. Other objects are left out of exports (counted, so the file says it's incomplete) and never changed by an import |

**Export.** The admin picks CSV or LDIF and the attributes, in order (each list suggests some). The objects are the list's
(with the search typed) or the query's, read again as the admin when the file is downloaded:

- Secrets are never exported: anything the console never reads (`unicodePwd` and the other password and key attributes,
  LAPS and BitLocker values, security answers and authenticator secrets, `HiddenAttributes`), any attribute whose name says
  it's LAPS, BitLocker, KDS, TPM or PWM (`msLAPS-*`, `ms-Mcs-AdmPwd*`, `msFVE-*`, `msKds-*`, `msTPM-*`, `pwm*`), and
  permissions. An export naming one is refused as a whole, before anything is read. Constructed attributes the console
  doesn't read are refused too.
- CSV starts with the distinguished name, then one column per attribute, UTF-8 with a byte order mark for Excel. Every
  cell is quoted, several values share a cell separated by "; ", GUIDs and SIDs are written out and other binary values as
  base64, and a cell that starts with `=`, `+`, `-`, `@`, a tab or a line break gets an apostrophe first, so a spreadsheet
  never runs a value as a formula.
- LDIF (RFC 2849) has one record per object. A value is written as it is only when it's plain ASCII that doesn't start with a
  space, colon or less-than and doesn't end with a space; anything else, binary values included, is base64 after `::`.
  Long lines are folded at 76 characters.
- Like query downloads, an export is read once and sent in parts of about a million characters, the rest kept for 5 minutes
  for the admin who started it, and the download link is a random token the portal keeps for 30 minutes for that admin.
  An object too large for one part on its own loses its largest attributes' last values until it fits. The Users list's
  export searches the way the list does (display name, username, sign-in name and email, advanced objects included), never by
  a hidden attribute. The file's name ends in `-incomplete` when more objects matched than `MaxExportRows`, some were left
  out, or an attribute had more values than SHIP reads or than fit. Each export is event 7680, naming the attributes, never a value.

**Import** works in four steps: upload, match the columns, preview, apply.

- The file is CSV as spreadsheets write it: a byte order mark is dropped, the delimiter is a comma, semicolon or tab
  (whichever the first line has most of), values may be quoted with quotes doubled inside and may hold line breaks, and
  empty lines are skipped. It must be UTF-8. A quote that never closes, a row with more values than headings, or an empty
  or repeated heading stops it with the line number; nothing is guessed.
- SHIP guesses where each column goes from its heading (attribute names, and "First name", "Email", "Username", "Groups"
  and the like). Groups in a cell are separated by semicolons or vertical bars, named by sAMAccountName or objectGUID.
- **Changing existing objects:** each row finds its object by sAMAccountName, userPrincipalName or objectGUID (the admin
  chooses), as the admin, among the allowed kinds; a value that finds none or several is skipped. Empty cells leave an
  attribute alone unless the admin chooses that they clear it. Columns can set the allowed attributes, join groups and
  leave them.
- **Creating users:** each row is a new user, made the way the New user wizard makes it: the full name, display name,
  sign-in name (`first.last`) and pre-Windows 2000 name are filled in from the first and last name unless the file has them
  (with only one of them, the sign-in name is needed, and the pre-Windows 2000 name is its first 20 characters when missing),
  in the container the admin picks or the template's default OU, with a template's values, groups and options when one is
  chosen. Other columns are set once the user exists, after the template's values (a column replaces the template's value).
  Every new user gets a password generated from the domain's rules and SHIP's own, sent back once in the results; with
  `AllowPasswordColumn` on and a column mapped to it, the file's passwords are used instead, checked against SHIP's password
  rules in the preview and never shown, logged or kept: the plan keeps only a keyed hash of each, and applying sends them
  again and must match. (A set-password link can't be used for a new account: it needs a recovery email and a password set
  before.) The results page offers "Copy password" for each new user and a results CSV that includes the passwords only
  when the admin ticks it; nothing keeps them once the page is left.
- **The preview** reads and checks every row as the admin and changes nothing: what it would create or change (old and new
  values), what's already that way, and what's skipped and why. Every guard of the console applies: never the admin's own
  account, critical objects (krbtgt, domain controllers, the domain), or protected accounts and groups while
  `Admin:AllowProtectedAccounts` is off; only the `Attributes` listed (at most 50 columns), never hidden or
  `ReadOnlyAttributes` ones, a new user's names included (a column naming one refuses the whole preview), and for new users
  only attributes users have; values checked against their syntax and range as the All attributes tab checks
  them, and only where the attribute holds at most one value; names checked the way the New user wizard checks them
  (format, then free across the domain), and two rows changing the same object or creating the same name skip the later
  one; groups that resolve to exactly one group the admin may change, and a group never leaves a group when that could
  take the admin out of the admin group (or SHIP can't tell), as the Members tab refuses it. Previews need a recent
  sign-in, like bulk actions. What a template writes (its values, groups, default OU and options, as it resolves) is part
  of what the preview approved. A preview whose answer wouldn't fit one channel message is refused (split the file), and no
  plan is kept.
- **Applying** needs that preview, from the same admin, within 30 minutes, and goes a few rows at a time, each under the
  directory write lock. Each row is read and checked again first and applied only when it would still do exactly what the
  preview showed; otherwise it's left alone ("it changed since the preview"). The changes go through the console's own
  operations, so their rules hold too: the New user wizard's for new users (the account added disabled, then its password
  and flags, removed again if a step fails), the All attributes tab's for values (values to remove must still be there, the
  self-lockout and admin group guards, a recent sign-in), and the Members tab's for groups (the admin's routes into the admin
  group, protected groups, users who must change their password). A user created whose group or value was then refused is
  reported as partly done. One row failing doesn't stop the rest, Stop ends the plan, and the results can be downloaded as
  CSV (also from a preview where every row is skipped or already that way). Events 7682 to 7685 and 7687 record previews, rows and plans, besides the console's own events for each change.

If the `ImportExport` section can't be used, every import and export request is refused (event 2006); the rest of the
console keeps working.

### History: attribute history and SHIP's activity

Every object page in the admin console has a **History** tab, and the console has an **Activity** page. Both are for
members of the admin group only, and neither needs a recent sign-in: they only show what happened.

| Setting | Default | Meaning |
|---|---|---|
| `AttributeHistory` | `true` | Shows the History tab's attribute history. When `false`, those requests are refused |
| `Activity` | `true` | Shows the Activity page and each object's SHIP activity. When `false`, those requests are refused |
| `MaxEventsScanned` | `5000` | The most events one search reads from the event log, newest first (500 to 20,000), before filtering by who, object and words. When more match the time range, part of SHIP and outcome, the results say so |
| `ActivityDays` | `90` | How many days back the Activity page may search (1 to 3,650). Windows keeps only as much of the Application log as its size allows, so older events may be gone anyway |

**Attribute history** comes from Active Directory's replication metadata (`msDS-ReplAttributeMetaData`, and
`msDS-ReplValueMetaData` for linked attributes such as `member` and `manager`, read in ranges up to 5,000 values), read as the
signed-in admin (S4U), so Active Directory decides what each admin sees. For each attribute it shows when it last changed,
on which domain controller (from the originating DSA's NTDS Settings DN, or its invocation ID when that DC is gone) and how
many times it was written; for each linked value, when it was added and, for removed ones, when they were removed (Active
Directory keeps those for the tombstone lifetime; values added before the forest kept link metadata aren't listed).
Replication metadata never holds old values, and SHIP never reads the attributes themselves here:

- Attributes `Admin:HiddenAttributes` names are left out completely.
- Secrets (the ones the console never reads: LAPS passwords, BitLocker keys, security answers, authenticator secrets and
  the attributes the policy names for them) only say when they changed, never a value, and their linked values are not named.
- `unicodePwd` and the attributes Active Directory keeps with it (`ntPwdHistory`, `lmPwdHistory`, `dBCSPwd`,
  `supplementalCredentials`) show as one "password changed" row.
- Each metadata value is an XML document; one with a DTD, more than one root, repeated or nested fields, or a missing name,
  number or time isn't guessed at: it's left out and counted (event 7505).

Any object the admin can read in the domain's own partition has a history, critical ones included. Each look is recorded
(event 7502). In direct LDAP mode there's no History tab: replication metadata is Active Directory's and SHIP reads it as the
admin through the broker.

**The Activity page** lists SHIP's own events: the broker's entries in the DC's Application log (source *SHIP Broker*, IDs
1000 to 9999), which the broker reads itself when an admin asks; the portal never reads the log. Admins filter by time
(days in the portal's time zone; a week unless they choose), part of SHIP (the ranges in [Event IDs](#7-event-ids)), outcome
(information, warning or error), performed by (part of a username or a SID), an object involved (events about it or performed by
it), and event text (words in the whole message, also past what's shown), and can download
the result as CSV (at most 5,000 events, quoted and formula-safe like query results). Each object's History tab lists the
newest 20 events about that object or done by it, as far back as `ActivityDays`.

- The broker builds the event log query from typed values only (times, event ID ranges, levels); who, object and words are
  matched afterwards, and counts are made after that. An object is matched by the `Targets` and `ActorSid` lines every
  request's events carry (see [Event IDs](#7-event-ids)), never by message text, and the object is read as the admin first,
  so it must exist and be visible to them. Events written before this version don't carry those lines; find them by words.
- Messages are passed on without the error details the event log keeps (stack traces stay on the DC), and cut at 1,000
  characters. When an event is too long for one entry, the event log keeps the rest in entries of their own that start with
  `...`; those are listed with a note that the event log has the rest, never their text, since they can start inside the
  error details.
- Every page of a search holds the same events as its first page: the portal passes on the first page's time range and the
  newest record it read, and the broker leaves out anything logged since (such as the search's own event 7500). A start that
  has since slipped past `ActivityDays` is moved up to it. Searching again starts afresh.
- At most two searches read the log at once; others wait a few seconds and are then told to try again.
- Each search and download is recorded (events 7500 and 7501), with the filters, so the log shows who looked at it.
- In direct LDAP mode there's no broker and the portal keeps no log of its own to browse (its events go to the container's
  log), so the Activity page says so and searches are refused.

If the `History` section can't be used, its requests are refused (event 2006); nothing else depends on it.

### AdminLifecycle: copy, rename, move and delete

The console's **More** menu on a user, group, computer, contact or OU page offers Copy (users only), Rename, Move and
Delete; an OU's Contents tab moves several objects at once. Each runs as the signed-in admin (S4U), so Active Directory's
own permissions decide; these settings and the rules below only narrow them. None of it is offered in direct LDAP mode.

| Setting | Default | Meaning |
|---|---|---|
| `AllowDelete` | `true` | Lets admins delete users, groups, computers, contacts and empty OUs. `false` refuses every delete |
| `AllowSubtreeDelete` | `false` | Lets admins delete an OU or container together with everything inside it (a user or computer with objects of its own, such as BitLocker recovery information, can always go with them after the same checks) |
| `MaxSubtreeDelete` | `500` | The most objects (every level) an OU may hold to be deleted with what's inside; 1 to 5000 |
| `MaxBulkMove` | `100` | The most objects one move takes, counted after duplicates and objects the admin can't see are dropped (for a bulk move, the ones its preview would move); 1 to 500 |
| `CopyAttributes` | ADUC's list plus job title: `company`, `department`, `title`, `physicalDeliveryOfficeName`, `streetAddress`, `postOfficeBox`, `l`, `st`, `postalCode`, `c`, `co`, `countryCode`, `manager`, `profilePath`, `homeDirectory`, `homeDrive`, `scriptPath` | What a copy of a user takes from the original. Names, sign-in names, SIDs, email, phone numbers, the recovery email, passwords, security answers and authenticator secrets (`pwm*` and the attributes the policy names), photos, certificates and keys, account flags and memberships are refused here (the section doesn't load with them). Attributes `Admin:HiddenAttributes` or `Admin:ReadOnlyAttributes` name, and ones the schema doesn't let SHIP write on a user (only text, numbers and links to objects), are left out |

- **Copy** opens a form filled from the original the way ADUC's Copy is: the same OU, the attributes above (profile and home
  folder paths show the original's username as `%username%`, which becomes the new one) and the groups the original is
  directly in that the admin can see (up to 100; the primary group isn't copied, new users start in Domain Users). The
  admin can change or drop each before creating. Names start empty and nothing identifying is copied. Object templates
  (`AdminTemplates`) don't apply to a copy: the user being copied is the template. From there a copy is created exactly
  like a user from the **New** wizard, by the same code: the names are checked the same way (nobody may use the
  pre-Windows 2000 or sign-in name, or answer to them at sign-in as `name@suffix` for every UPN suffix the forest knows,
  and nothing in the OU may have the full name), the suffix must be the forest's, the user is added disabled in one LDAP
  add, then gets its password, then its final flags (turned on unless the admin keeps it disabled, password never expires,
  must change at next sign-in); if any of those fails, the new user is removed again. The groups come last, each reported
  on its own (events 7101 and 7102). "Must change at next sign-in" and "Password never expires" exclude each other. Like
  every new user, a copy needs a recent sign-in, since it sets a password. It's recorded as a creation (7250 to 7257) and
  as a copy of the original (7201).
- **Rename** changes the name in the object's DN with a modify DN, and for users their first, last and display names,
  pre-Windows 2000 name and sign-in name (groups: their pre-Windows 2000 name), checked for uniqueness like Copy. Each
  name changes by removing the exact value read and adding the new one in one modify, so a change made meanwhile is refused
  rather than overwritten. The dialog also sends the names it showed: a name left as shown keeps whatever is there now
  (so a stale dialog doesn't rename the object back), and one someone else changed since the dialog opened is refused,
  including one they cleared (unless what the dialog showed was only the stand-in for an unset name, such as the username
  for a display name). Changing a sign-in or pre-Windows 2000 name needs a recent sign-in. Computers keep their
  pre-Windows 2000 and DNS names (renaming those in AD alone breaks the computer's trust with the domain; rename it in
  Windows), and the admin group can't be renamed in a way that would stop `Admin:Group` finding it.
- **Move** takes one or more objects to an OU or container picked in the tree, with a modify DN each. Never into System or
  Domain Controllers (Users and Computers are fine). Objects SHIP never changes, objects protected from accidental deletion
  (which Active Directory won't move either; clear that on the object's page first), and the admin group when `Admin:Group`
  names it by DN, stay where they are and are reported; the rest move. An OU moves with everything inside it, so the broker
  looks inside first (with its own rights, since the admin may not see everything): it isn't moved or renamed when something
  inside is critical, or holds protected accounts while `Admin:AllowProtectedAccounts` is off, and protected accounts inside
  need a recent sign-in. Moving the admin's own account (or an OU holding it) asks the admin to confirm first, since it can
  change which policies and delegated permissions apply to them.
- **Delete** shows what goes with the object (its group memberships, a group's members, how many objects are inside it)
  and whether the AD Recycle Bin can bring it back (a stronger warning when it's off or unknown), and needs the object's
  name typed. When the Recycle Bin is on, the message after the delete says it can be restored and links to the
  console's Deleted objects page, filtered to its name. It's never offered for critical objects, the admin's own account or an OU it's in, the admin group (or an
  OU holding it), or a group the admin is a member of, directly or through other groups (or an OU holding one), since
  their access to the console may run through it; a membership that can't be checked counts as one. An object protected from accidental deletion needs that cleared first, as a step of its own that needs a
  recent sign-in and is recorded on its own (event 7201). The preview lists every reason SHIP won't delete it, and offers
  to clear the protection only when that's the only one. Protection inherited from an OU above isn't the object's own,
  so clearing refuses and says to change it on that OU instead. Active Directory's tree delete removes everything inside an
  object without checking each one, so the broker reads what's inside with its own rights first: nothing inside may be
  critical, protected from accidental deletion, protected while `Admin:AllowProtectedAccounts` is off, or hidden from the
  admin, and there may be no more than `MaxSubtreeDelete` objects. The admin confirms the count (which must still match) and
  needs a recent sign-in. Just before the tree delete, the broker reads what's inside again and deletes nothing if it's
  no longer exactly what was checked (changes through SHIP wait until the delete is done, so this catches changes made
  outside SHIP). OUs and containers are only deleted with what's inside when `AllowSubtreeDelete` is on; a user
  or computer with objects of its own (devices, BitLocker recovery information) goes with them after the same checks, as in
  ADUC. Deleting a protected account needs a recent sign-in too.
- Only objects in the domain's own partition are renamed, moved, deleted or used as a destination: never Configuration,
  Schema or the DNS application partitions, which an objectGUID can also name.
- Events 7201 to 7204 record every action and refusal with the object's name, objectGUID and DN, never attribute values or
  passwords. If this section can't be used (it breaks its rules), Copy, Move and Delete are refused (event 2006); Rename
  and the rest of the console don't depend on it.

### RecycleBin: deleted objects and the AD Recycle Bin

The console's **Deleted** page lists what's in the domain's Deleted Objects container and restores it, the way the AD
Administrative Center's Recycle Bin view does. Everything runs as the signed-in admin (S4U), so Active Directory's own
permissions decide: by default only Domain Admins can list Deleted Objects, and restoring needs the Reanimate Tombstones
right on the domain plus permission to create the object where it goes. None of it is offered in direct LDAP mode.

| Setting | Default | Meaning |
|---|---|---|
| `AllowRestore` | `true` | Lets admins restore deleted users, groups, computers (and service accounts), contacts and OUs. `false` still lists them |
| `MaxScanned` | `2000` | The most deleted objects one search looks at (100 to 10000); a search that finds more asks the admin to narrow it down |

- **Is it on?** SHIP reads `msDS-EnabledFeature` on `CN=Partitions` (and the feature's `msDS-EnabledFeatureBL`) in the
  Configuration partition. When it's off, the page explains what the Recycle Bin is and shows the PowerShell that turns it
  on (`Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target '<forest>'`, run as
  an Enterprise Admin; it can't be turned off again). SHIP never turns it on. When SHIP can't tell, it treats it as off:
  nothing is listed or restored.
- **How long?** The page says how many days after deletion an object stays restorable: `msDS-deletedObjectLifetime` on
  `CN=Directory Service`, or `tombstoneLifetime` when that isn't set, or 60 days when neither is. After that the object is
  recycled: it's still listed (read-only, marked recycled) until Active Directory removes it, but can't be restored.
- **The list** shows each deleted user, group, computer, contact and OU with the name it had (`msDS-LastKnownRDN`), its type,
  when it was deleted (`whenChanged`), where it was (`lastKnownParent`: a link when that OU still exists, "deleted" when it
  was deleted too) and whether it can still be restored. Newest deletions come first (the DC sorts them, so a search that stops at `MaxScanned` keeps the
  recent ones); it can be filtered by type and by name, username or display name.
- **Restore** puts the object back where it was by default, with Active Directory's own restore (one modify of the deleted
  object that removes `isDeleted` and sets its new DN, with the Show Deleted control), so it comes back with its attributes,
  group memberships, SID and password as they were, enabled or disabled as it was; the page then shows its state and links to
  it, and the console's directory tree reads its open levels again so a restored OU shows up. If the OU it was in was deleted too, the admin can restore those OUs first (outermost first, up to 10 levels; only the ones the page showed, so if another admin deleted one more meanwhile the restore stops and asks to check again), or choose
  another OU or container. If something there has its name now, it needs a new name. Objects that were inside a restored OU
  stay deleted until they're restored too.
- SHIP never restores critical objects (krbtgt, domain controllers, objects Windows marks critical). Protected ones
  (`adminCount=1`) follow `Admin:AllowProtectedAccounts` and need a recent sign-in. An object whose username or sign-in name
  another account uses now isn't restored (rename that account first). Restored objects only go into OUs and containers in
  the domain's own partition, never into System or Domain Controllers, and only deleted objects directly in this domain's
  Deleted Objects container are listed or restored.
- Events 7450 to 7453 record every restore and refusal with the object's name, objectGUID and DN, never attribute values.
  If this section can't be used (it breaks its rules), the Deleted page refuses (event 2006); the rest of the console
  doesn't depend on it.

### PasswordPolicies: fine-grained password policies

The console's **Password policies** page shows the domain's own password and lockout settings (read-only, from the domain
object, where the Default Domain Policy writes them: `minPwdLength`, `pwdProperties` for complexity and reversible
encryption, `pwdHistoryLength`, `minPwdAge`, `maxPwdAge`, `lockoutThreshold`, `lockoutDuration`,
`lockOutObservationWindow`) and every fine-grained password policy (Password Settings Object, PSO) in
`CN=Password Settings Container,CN=System,<domain>`, lowest precedence first, with every setting decoded (ages and
durations from Active Directory's negative 100 ns intervals, "never" from its most negative value or 0) and who it applies
to (`msDS-PSOAppliesTo`, users and groups as links). Everything is read and changed as the signed-in admin (S4U); by
default Active Directory only lets Domain Admins read or change PSOs, so a delegated admin sees the domain's settings and a
note, and a change Active Directory refuses says so.

| Setting | Default | Meaning |
|---|---|---|
| `AllowChanges` | `true` | Lets admins create, change and delete PSOs and choose who they apply to. When `false`, the page only shows them |
| `ShowOwnPolicy` | `true` | When someone signed in changes their password, the checklist shows the rules of the PSO that applies to them (`msDS-ResultantPSO`), read with the broker's rights since people can't read PSOs themselves, and without the policy's name. The helpdesk's generated passwords and typed-password checklist follow the PSO of the user being helped, read the same way. When `false`, everyone sees the domain's rules. The domain controller checks the real ones either way |

- **Create and edit** check Active Directory's own rules first, so the message names the setting: precedence 1 or more,
  minimum length 0 to 255, history 0 to 1024, lockout threshold 0 to 65535, a minimum age shorter than the maximum age
  (unless passwords never expire), a lockout reset time of at least a second, and a lockout duration at least as long as
  the reset time (or until an admin unlocks the account); ages and durations up to 100 years. A new PSO is created with all
  its settings in one LDAP add (event 7480) and applies to nobody until users or groups are added. An edit is reviewed old
  against new, then only what the admin changed is written, each value by deleting the exact value read and adding the new
  one in one modify, which Active Directory refuses if it changed meanwhile; SHIP then reads the policy again, runs every
  check again and retries (up to three times). A setting someone else changed that the admin didn't touch is kept, and one
  they both changed is refused with "reload". The name is chosen at creation (rename it with ADAC). Event 7481 names the
  settings that changed, and 7485 warns when one made passwords easier to attack (reversible encryption on, complexity off,
  a shorter minimum length or history, lockout off or later, passwords expiring later or never).
- **Apply and unapply** adds or removes users and global security groups (the only objects Active Directory applies a PSO
  to; computers, contacts, other group scopes and distribution groups are refused) in one modify of `msDS-PSOAppliesTo`,
  with the DNs SHIP read itself by objectGUID (event 7483). Critical objects such as `krbtgt` are refused.
- **Delete** needs the policy's name typed (event 7482). A PSO protected from accidental deletion (ADAC protects new ones
  by default) isn't deleted; clear that in ADAC first.
- Every change needs a recent sign-in (`Admin:ProtectedActionMaxSignInAge`). A PSO that applies to a protected account or
  group (`adminCount=1`, such as Domain Admins), or to anything SHIP can't check (more values than it reads, objects the
  admin can't see, or `msDS-PSOAppliesTo` hidden by `Admin:HiddenAttributes`), and adding or removing protected accounts
  or groups, follow `Admin:AllowProtectedAccounts`. SHIP looks at the users and groups a PSO is applied to directly
  (`adminCount`), not at the members of those groups. Settings `Admin:HiddenAttributes` or `Admin:ReadOnlyAttributes`
  name aren't changed.
- **Your own password**: changing a PSO's maximum age or precedence, applying it or no longer, and deleting it are refused
  when that may leave the admin with a maximum age that makes their password expire right away while "User cannot
  change password" is on for them (or SHIP can't tell): they couldn't sign in again. SHIP works out which policy wins for
  them after the change the way Active Directory does (one applied to the account directly beats one applied through a group,
  then the lowest precedence, otherwise the domain's rules), from every PSO's `msDS-PSOAppliesTo` and their token's
  groups, and checks the winner it finds now against their `msDS-ResultantPSO` (read with the broker's rights, like the
  change-password checklist, so it can't be hidden from them). Anything it can't read or check counts against the change,
  as if the policy in question applied: `pwdLastSet`, `userAccountControl`, their permissions, their groups, a PSO whose
  `msDS-PSOAppliesTo` is empty (it can't be told from one they can't read) or can't all be placed, more PSOs than SHIP
  lists or ones it can't read, a winning PSO they can't see, or a winner that doesn't match (then every PSO might apply).
  Admins whose account may change its password, or whose password never expires, are never held up.
- **Applying to many at once**: the page sends the users and groups picked in batches of 50 (what the broker takes in
  one change) and stops at the first batch that's refused, saying how many were applied.
- A user's page shows the policy that applies to them (`msDS-ResultantPSO`, read as the admin) with a link, or the domain's
  rules; the reset dialog uses the same rules, as before.
- Only PSOs in the domain's own Password Settings Container count; an objectGUID that names anything else reads as not
  found.
- **Direct LDAP mode** doesn't offer the page (it can't act as the admin, and by default a service account can't read
  PSOs). On Active Directory and Samba the change-password checklist still reads a user's own resultant PSO with the
  service account when it can; otherwise it shows the domain's rules.
- Events 7480 to 7486 record every change and refusal, naming settings but never values. If this section can't be used,
  the page shows policies without offering changes, every change is refused (event 2006), and the change-password
  checklist shows the domain's rules; changing a password itself never depends on it.

### AdminDelegation: permissions and Delegate control

Every object page in the console has a **Permissions** tab, and OUs have **Delegate control**, SHIP's version of ADUC's
Delegation of Control wizard: the way to give a helpdesk group exactly the rights it needs (resetting passwords,
unlocking accounts) without giving SHIP or anyone else more rights. Everything runs as the signed-in admin (S4U), so the
admin must be allowed to read (and, to delegate, change) the object's permissions in Active Directory; these settings only
narrow that. None of it is offered in direct LDAP mode.

| Setting | Default | Meaning |
|---|---|---|
| `AllowDelegation` | `true` | Offers Delegate control on OUs, and taking back permissions given that way. `false` leaves the Permissions tab read-only |
| `AllowCustomPermissions` | `true` | Lets admins choose their own permissions (attributes, extended rights, creating and deleting objects) as well as the common tasks |
| `AllowBroadTrustees` | `true` | Lets admins give permissions to Everyone, Authenticated Users, Domain Users, Domain Computers and similar groups, always with a strong warning to confirm and a recent sign-in. `false` refuses them |
| `MaxEntriesPerChange` | `100` | The most permission entries one delegation adds (counted after duplicates are dropped), or one removal takes away (every entry a choice matches counts); 1 to 200 |

- **Permissions tab.** The owner and every entry of the object's DACL, read as the admin with the SD flags control
  (owner and DACL only; auditing is never read), decoded the way ADUC's Advanced Security Settings shows them: who (SIDs
  named from the domain as the admin can see it, and the well-known and Builtin names), allow or deny, the rights ("Full
  control", "Read", "Reset Password", "Read and write pwdLastSet", "Create user objects"; property, property set,
  extended right and class GUIDs named from the schema's schemaIDGUID and attributeSecurityGUID and the forest's
  CN=Extended-Rights, read once an hour), which objects it applies to (this object, descendants, descendant user objects
  and so on), and whether it's inherited. Entries that give full control, change the permissions or the owner, or
  replicate directory changes (DCSync, or all extended rights on the domain) to an account that isn't an admin or the
  system are highlighted. "Inherited from" isn't worked out; inherited entries are marked as such.
- **Check effective access** estimates what a user, group or computer may do on the object: the common rights (full
  control, read and write all properties, delete, read and change permissions and owner, creating child objects, reset
  and change password, pwdLastSet, lockoutTime, userAccountControl, group membership, LAPS passwords, replicating
  directory changes), each with the entry that decided it. It uses the principal's SID, its groups (tokenGroups, read as
  the admin, so nested and primary groups count), Everyone, Authenticated Users and SELF on their own object or a group
  they're in (AD puts the object's SID in place of SELF); deny entries before allow ones in the order Windows evaluates
  them, where a right on everything (such as write all properties or full control) counts as denied when it's denied
  for one attribute, class or extended right first; and the owner's implicit right to read and change the permissions
  (unless an OWNER RIGHTS entry says otherwise). It's an estimate: privileges, claims, how they sign in and
  conditional entries aren't considered. Each estimate is recorded (event 7535).
- **Delegate control** (an OU's Permissions tab): pick users, groups or computers (or Everyone or Authenticated Users),
  then the **Helpdesk** preset (exactly what SHIP's helpdesk does as the helpdesk user, following the `Helpdesk` section as it
  is now: Reset Password and read and write `pwdLastSet` when it may reset passwords, read and write `lockoutTime` when it
  may unlock, read `userAccountControl` and its `ProfileFields`, and write the security answers or authenticator attribute,
  never read it, only when SHIP keeps them in one and the helpdesk may clear or reset them, with a warning; unavailable
  while that section can't be used), or common tasks: reset passwords and force a change at next sign-in, unlock accounts, read all user information,
  create, delete and manage user accounts or groups, modify group membership, join computers to the domain, read LAPS
  passwords (Windows LAPS and legacy LAPS, whichever the schema has) and read BitLocker recovery keys; or custom
  permissions (which objects they apply to, general rights, reading and writing attributes or property sets, creating
  and deleting objects of a class, extended rights and validated writes). Every name is resolved against the forest's
  schema and extended rights; one that doesn't resolve refuses the task (for example LAPS when neither schema is there)
  instead of granting something else. Custom permissions never give rights on secrets (passwords, LAPS and BitLocker
  attributes, `pwm*`, the security answers and authenticator attributes and everything the console never reads, or a
  property set that includes one, such as Private Information), nor write msDS-GroupMSAMembership, which decides who may
  read gMSA passwords; the LAPS and BitLocker tasks do that on purpose.
- **Review, then apply.** The wizard shows exactly the entries it would add (each inherited by everything below the OU,
  or only by descendant objects of one class) and the ones already there. Risky choices come with warnings to confirm:
  groups that hold everyone, full control, changing permissions or the owner, all extended rights, writing attributes
  that let someone take over accounts (such as servicePrincipalName or msDS-KeyCredentialLink, or a property set holding
  one, such as Public Information), DCSync rights, and the LAPS, BitLocker and joining computers tasks (joining writes
  account restrictions, which include resource-based delegation). A task that writes such an attribute is warned about
  the same way. Applying needs a recent sign-in, the warnings confirmed and the same plan the admin reviewed: the broker
  works it out again from a fresh read with every check, and refuses if it differs, including when an entry that was already there went meanwhile (so it would be added unreviewed). The new entries go after the OU's
  own entries and before inherited ones, as Windows orders them; an OU whose permissions aren't in that order is refused
  (ADUC offers to fix it). The DACL is written the way every SHIP permissions change is (the same helper as "User cannot
  change password" and deletion protection): read again as the admin right before writing, written only if it's still
  exactly what was read (its entries and its inheritance flags), and read back afterwards. If someone changed it meanwhile,
  the broker reads and checks everything again (the OU, what's inside it, the trustees, the plan) and tries again, up to
  three times, so their change is kept. A write whose read-back doesn't match (Active Directory changed an entry, or
  someone wrote at the same moment) isn't tried again: it's recorded as made (event 7530 or 7532) with a warning (7536),
  and the wizard and the Permissions tab say it was written but couldn't be confirmed instead of confirming it. When the
  permissions can't be read at all after the write, they say it was saved (`admin_saved_unreadable`) and reload.
- **Where.** Only OUs: never the domain itself, AdminSDHolder, System, Domain Controllers, containers or anything
  Windows marks as critical. An OU with something critical inside (a domain controller, krbtgt), read with the broker's
  rights so objects the admin can't see count too, is refused; protected accounts inside are mentioned, since
  AdminSDHolder keeps them from inheriting. SHIP never gives permissions to krbtgt, domain controllers or their groups
  (Domain Controllers, Read-only Domain Controllers, Enterprise Read-only Domain Controllers, Cloneable Domain
  Controllers, ENTERPRISE DOMAIN CONTROLLERS), guests, anonymous or distribution groups (which never get into anyone's
  token).
- **Taking it back.** The Permissions tab lists what was delegated on the OU: its own allow entries that what's below
  inherits, for accounts that aren't admins, the system or part of how Windows works (CREATOR OWNER, SELF, ENTERPRISE
  DOMAIN CONTROLLERS, the read-only and cloneable domain controllers' groups and the like), grouped by account and named after the common task when every entry of one is there.
  Removing them needs a recent sign-in and is refused if the permissions changed since the admin opened them; each entry
  must still match exactly. Deny entries, inherited entries and anything else are never removed here, and neither are
  entries for the admin themselves, the admin group (`Admin:Group`) or a security group in it, directly or through other
  groups: those can be an admin's own access to the OU (their route into the console), so they're changed in ADUC. An
  account whose groups SHIP can't follow (memberOf hidden or unreadable, an account that no longer exists) counts as one.
  The tab doesn't offer those for taking back, and a removal that retries after a change made meanwhile checks the
  groups again.
- Events 7530 to 7536 record each delegation (with every entry added: who, rights, where it applies), removal, refusal
  and risky grant. If this section can't be used (it breaks its rules), delegating and removing are refused (event
  2006); the Permissions tab and effective access keep working without the Delegate control button.

### Helpdesk: helping callers

Members of a helpdesk group get a **Helpdesk** page: they find the person who called, check it's really them, and then
reset their password, unlock their account, or clear their security questions or authenticator app. It replaces PWM's
Helpdesk, with the caller check built in. Every change runs as the helpdesk user (S4U), so what Active Directory
delegated to them decides; these settings only narrow it, never widen it. On each of the helpdesk's OUs, use **Delegate
control** with the **Helpdesk** preset for the helpdesk group: it grants exactly what the actions turned on here need, on
user accounts (Reset Password and pwdLastSet for resets, lockoutTime for unlocking, reading `userAccountControl` and the
`ProfileFields`, and writing the answers or authenticator attribute only when SHIP keeps them in one and the helpdesk
may clear or reset them; pwdLastSet also when SHIP keeps them in its own files), and nothing more. Like the admin console, the helpdesk only works from `Admin:AllowedNetworks`
when that's set (see "Only from your network"); while the `Admin` section can't be used, it refuses every network. The
set-password links it sends work from anywhere.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns the helpdesk on |
| `Groups` | `[]` | Groups (sAMAccountName or distinguished name) whose members, nested ones included, may use the helpdesk. At least one is needed while it's on; a group that can't be found lets nobody in |
| `ScopeOus` | `[]` | OUs (sub-OUs included) whose users the helpdesk finds and helps. At least one is needed while it's on; nobody outside them is shown or changed, and OUs outside the domain's own partition are never searched |
| `ProfileFields` | `title`, `department`, `mail`, `telephoneNumber` | What the user card shows, in order. Only `title`, `department`, `company`, `physicalDeliveryOfficeName`, `mail`, `telephoneNumber`, `mobile` and `description` can be chosen; anything else is refused. Search results and cards carry the email, and a search matches the `mail` attribute, only when `mail` is in the list. The sign-in name (`userPrincipalName`) is always searched, so where it's the same as the email address a search by that address still finds the account |
| `MaxSignInAge` | `00:15:00` | Password resets, clearing security questions and resetting authenticator apps need a sign-in at most this old (1 minute to 8 hours). Unlocking doesn't |
| `AllowDirectLdap` | `false` | In direct LDAP mode the helpdesk can't act as the helpdesk user: changes use the service account's rights, only for accounts in `DirectLdap:AdminOus`. The helpdesk is only offered there when this is on |
| `AllowPasswordReset`, `AllowUnlock`, `AllowClearQuestions`, `AllowResetAuthenticator` | `true` | What the helpdesk may do. At least one has to stay on while the helpdesk is. `AllowResetAuthenticator` also covers removing someone's passkeys |
| `VerifyByEmailCode` | `true` | Check callers with a code SHIP emails to their recovery email, which they read back. The code only works for the helpdesk user who sent it |
| `VerifyByAuthenticator` | `true` | Check callers with a current code from their authenticator app (recovery codes aren't taken). Wrong codes count against the account's recovery budget |
| `VerifyBySecurityQuestions` | `true` | Check callers with their security questions: the helpdesk sees the questions (the same ones password recovery asks) and types the answers; all of them must be right. Wrong answers count against the account's own limit, shared with recovery |
| `PasswordResetVerification`, `UnlockVerification` | `AnyMethod` | How the caller must be checked first: `AnyMethod` (any check that's on) or `CodeOrAuthenticator` (a code by email or from the app; answers alone aren't enough). Unlocking alone may also be `NotNeeded`, leaving it to Active Directory's delegation; every other action is refused without a check |
| `ClearQuestionsVerification`, `ResetAuthenticatorVerification` | `CodeOrAuthenticator` | The same, for clearing security questions and resetting an authenticator app (or removing passkeys). An action needing a check that's turned off is refused when saving |
| `VerificationLifetime` | `00:10:00` | How long a passed check counts (1 minute to 1 hour), only for the helpdesk user who did it and only for that caller's account |
| `AllowSetPasswordLink` | `true` | The helpdesk may email a set-password link. Links point to [`Notifications:PortalAddress`](#notifications-security-notices-and-password-expiry-reminders), the address every email uses; without one there are no links (and a save where links are the only way to reset is refused). `false` also stops links already sent from working |
| `SetPasswordLinkAddress` | none | **Obsolete.** Links use `Notifications:PortalAddress`. When this is set (`https://`, plain `http://` only for this machine), links point here instead, so older settings keep working. It no longer turns links on or off: `AllowSetPasswordLink` does |
| `SetPasswordLinkLifetime` | `01:00:00` | How long a set-password link works (10 minutes to 1 day) |
| `AllowGeneratedPassword` | `true` | The broker generates a random password (from the user's fine-grained password policy, or the domain's rules, and SHIP's), shown to the helpdesk once |
| `AllowTypedPassword` | `false` | The helpdesk types the new password |
| `RequireMustChange` | `true` | A generated or typed password always has to be changed at the next sign-in |
| `MaxActionsPerHour` | `30` | The most actions one helpdesk user may take per hour (1 to 1000) |
| `MaxVerificationsPerHour` | `30` | The most caller checks (codes sent, codes and answers checked) one helpdesk user may make per hour (1 to 1000) |

How it works:

- **Who may help whom.** The broker checks the helpdesk group on every request. The helpdesk searches only under
  `ScopeOus`, as the helpdesk user, and never changes its own account, the built-in Administrator, Guest and krbtgt,
  accounts with `adminCount=1` or in a protected group (Domain Admins and the like), members of the admin group
  (`Admin:Group`), or members of a helpdesk group. Search results leave out its own account, built-in accounts and
  accounts with `adminCount=1`; group membership is only read when a card is opened, so the others can show up in a
  search, but their card says the helpdesk can't change them and offers nothing. Membership is read from the account's
  token groups with the broker's rights, which works for locked-out accounts too; when it can't be read, or one of those
  groups can't be found, the account counts as protected. While the `Admin` section can't be used, nobody can be shown
  not to be an admin, so the helpdesk changes nothing.
- **Checking the caller first.** Every action needs the check its setting asks for, done by the same helpdesk user for
  the same account within `VerificationLifetime`. The event log records which method was used for every action (7560).
  A manager's approval is reserved as a later method and isn't offered yet. Phone numbers wait for a text-message
  channel (TODO B18): codes go to the recovery email only.
- **Password resets.** The preferred way is a **set-password link**: SHIP emails the user a link that works once, until
  `SetPasswordLinkLifetime`, and their password doesn't change until they use it, so the helpdesk never knows it. The
  token is in the part of the link after `#`, which browsers never send to a server; the broker keeps only a hash of it,
  in memory (restarting the broker ends every link), and a new link for the same account ends the earlier one. When the
  user opens it, everything is checked again (the helpdesk is still on with links, the helpdesk user who sent it is still
  enabled and on the helpdesk, the account is the same one, in scope and not protected, and its password hasn't changed
  since the link was sent, by anyone; so no link goes to an account that must already change its password at the next sign-in,
  whose pwdLastSet is 0 and couldn't tell a later reset apart) and the password is set as the helpdesk user who sent it, so Active Directory's
  delegation still decides; it unlocks the account only when the caller check done before it was sent also met
  `UnlockVerification`; when it doesn't unlock (not allowed, or it failed), the page tells the user their password is set
  but the account is still locked. The card doesn't offer a link for an account that must already change its password.
  The page checks the new password against the account's own rules (its fine-grained password policy's, read with the
  broker's rights and never named, or the domain's, and SHIP's), which come with the link's check (event 7581 when they
  can't be read). Any link that doesn't work gets the same answer, after the failure floor, which it waits out
  without holding the directory write lock. Generated and typed passwords follow SHIP's password rules strictly (the helpdesk can't accept a warning) and
  must be changed at the next sign-in unless `RequireMustChange` is off. They also follow the fine-grained password policy
  that applies to the user (`msDS-ResultantPSO`, read with the broker's rights like their own change-password checklist,
  when `PasswordPolicies:ShowOwnPolicy` is on, and never named), or the domain's rules; if it can't be read, the domain's
  rules are used (event 7580) and the domain controller still checks the real ones. A reset with "must change" is
  refused, as in the admin console, while the user may not change their password ("User cannot change password" is on)
  or SHIP can't read whether they may: they couldn't sign in. Send a link instead, or have an administrator turn it off.
- **Security answers and authenticators in SHIP's files.** Kept in an attribute, clearing them is a write as the helpdesk
  user and Active Directory decides. With `SecurityQuestions:Storage` or `Authenticator:Storage` set to `BrokerFiles`, the
  file changes with the broker's rights, so the helpdesk first reads, as the helpdesk user, whether Active Directory lets
  them write `pwdLastSet` on the user (`allowedAttributesEffective`; the "force a password change" part of a delegated
  password reset) and refuses when it doesn't or can't be read (event 7561). The Helpdesk preset grants it for that
  too. In direct LDAP mode nothing runs as the helpdesk user, so the helpdesk's OUs decide, as for resets.
- **Telling the user.** A reset, an unlock, cleared security questions and a reset authenticator app send the user the
  matching [security notice](#notifications-security-notices-and-password-expiry-reminders), naming the helpdesk user
  (never the password): `Notifications:PasswordReset`, `AccountUnlocked`, `SecurityQuestionsChanged` and
  `AuthenticatorChanged` turn them off. A link sends nothing extra when it goes out (the link itself is the email); once
  the user sets a password with it, they get a notice saying so, from which address, and which helpdesk user sent the
  link.
- **Limits.** Each helpdesk user has hourly limits for actions and for caller checks; an account gets at most five codes
  or links per hour from the helpdesk, and a code can be sent again after a minute.
- If this section can't be used (it breaks its rules), every helpdesk request is refused (event 2006), and links stop
  working until it's fixed; nothing else depends on it.

### AdminLockout: sign-ins and lockouts

A user's **Overview** in the console has a **Sign-ins and lockouts** card, like the old LockoutStatus.exe. None of it is
offered in direct LDAP mode.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Shows the card: every DC's view of the user's sign-ins, and the lockout search |
| `LookbackHours` | `24` | How far back a lockout search looks at most (1 to 168); admins can choose less |
| `MaxEvents` | `5000` | The most Security log events one search keeps and looks at (100 to 50000), newest first, shared between the DCs it reads so the shares add up to it exactly. SHIP may fetch one more per DC to tell whether there were more |
| `AllDomainControllers` | `false` | Reads the Security log of every DC rather than only the PDC emulator's |

- **The real last sign-in.** `lastLogon`, `badPwdCount` and `badPasswordTime` aren't replicated: each DC keeps its own. SHIP
  finds the domain's DCs (the `nTDSDSA` objects under `CN=Sites` that hold the domain, RODCs too, and their servers'
  `dNSHostName`, kept only when a DC computer account in the domain has that name; the PDC emulator is the one the domain's
  `fSMORoleOwner` names), asks each for those and `lockoutTime` and
  `lastLogonTimestamp` (eight at a time, five seconds each, 20 seconds in all, at most 50 DCs), and shows the newest
  `lastLogon` with the DC it came from, next to `lastLogonTimestamp`, which is replicated but only updated every 9 to 14
  days. A DC that doesn't answer is shown as such (event 7624) and the rest still count. The user is read as the admin
  first, so only users the admin can see are looked up; the DCs are then asked with the broker's rights, for these
  attributes only, none of them confidential. Attributes `Admin:HiddenAttributes` hides are never asked for, and the card
  says they're hidden rather than "Never". `lockoutTime` is shown as the last lockout: it stays after the lockout duration
  runs out, so it's only shown as a lock while the account is locked now. Unlocking sets it back to 0, so after an unlock
  the card says the last lockout isn't recorded rather than "None".
- **Where lockouts come from.** **Find where the lockouts come from** (offered prominently when the account is locked out or
  a DC has a recent lockout or wrong password) reads the Security log of the PDC emulator, which records every lockout, or
  of every DC with `AllDomainControllers`: event 4740 (locked out, with the caller computer), 4771 (Kerberos
  pre-authentication failed, with the client's address), 4776 (NTLM, with the workstation's name; only failures) and 4625
  (a failed sign-in, with the logon type, workstation and address). The query asks the DC only for those IDs in the chosen
  hours (relative to the DC's clock, with five minutes more for clock skew; SHIP drops anything older) whose `TargetUserName` is the user's username or sign-in name (as stored, in lower and in upper case) or whose
  `TargetSid` (4740, 4771) or `TargetUserSid` (4625) is theirs, and SHIP then keeps only events whose SID is the user's (when they carry a domain SID) or whose name
  matches in any case. Names typed in another mix of case are missed unless the event carries the SID (4740 and 4771 do).
  Events are grouped by computer or address, those with lockouts and the most wrong passwords first, with counts, first
  and last seen, the newest 20 events each and a plain guess at what it is (an old saved password on a phone, a scheduled
  task, a service, a mapped drive, Remote Desktop, something on the DC itself such as Exchange or NPS). Names in the events
  come from the clients, so they're only shown. **Unlock** stays where it is, in the page header.
- **Who may search.** Reading the Security log needs Event Log Readers or Administrators. SHIP checks the admin's own
  Windows logon (S4U) for either (on a DC these are the domain's built-in groups) and refuses when it has neither or SHIP
  can't tell (event 7621). On the broker's own DC the log is read as the admin, so its own permissions decide too; another
  DC can't be read as the admin (an S4U logon can't sign in elsewhere), so the broker reads it with its own rights, which
  needs the broker DC's computer account in Event Log Readers there (otherwise that DC shows as not read, event 7622). When
  every log refuses, the admin is told they can't read it rather than that nothing happened.
- **Bounds.** At most `MaxEvents` events kept and looked at (SHIP may fetch one more per DC, only to tell the search was cut short), read newest first in batches, 30 seconds of reading (35 before SHIP stops
  waiting for a DC, less when the portal's request would run out first; a full 2 GB Security log takes about 15 seconds to
  scan, since the event log has no index), four DCs at a time, at most 50 DCs, and two searches at once on the broker; a search cut short says
  so, and so does a search of every DC in a domain with more than 50. Each search is
  recorded (event 7620) with the admin, the user, the hours, the DCs and how many events and sources it found, never the
  events themselves.
- If this section can't be used (it breaks its rules), the card says so and the rest of the user's page still works.


### Cleanup: stale accounts

The console's **Stale accounts** page (Manage) lists users and computers nobody has signed in to for `InactiveDays`, that
never signed in and were created at least `NeverSignedInDays` ago, or (users) whose expiry date has passed. The admin can
change the numbers for one look, include disabled accounts, and act on what they select. An optional scheduled run uses
the same rules. None of it is offered in direct LDAP mode.

| Setting | Default | Meaning |
|---|---|---|
| `InactiveDays` | `90` | No sign-in for at least this many days (15 to 3650; at least 30 for a run that changes accounts) |
| `NeverSignedInDays` | `30` | An account that never signed in only counts once it's this old (1 to 3650), so a new one isn't caught before its first sign-in |
| `IncludeExpired` | `true` | Users whose `accountExpires` has passed count too |
| `IncludeComputers` | `true` | Computers count too, for scheduled runs (domain controllers never do) |
| `ExcludeGroups` | `[]` | Groups (sAMAccountName or DN) whose members are never listed or changed: nested membership and the primary group count. If one can't be found (or the admin looking can't see it), nothing is listed and no run happens until it's fixed |
| `ExcludeOus` | `[]` | OUs (sub-OUs included) whose accounts are never listed or changed. Compared the way LDAP compares names, so `OU=Break\2Cglass` and `OU=Break\,glass` are the same OU (so are those in `Ous`) |
| `MaxScanned` | `5000` | The most objects one look or run reads (100 to 20000); a list cut short says so |
| `ScheduleEnabled` | `false` | Runs the rules every `EveryDays` days at `RunTime` and writes a report |
| `ScheduledAction` | `ReportOnly` | `ReportOnly`, `Disable` or `Move`. There is no delete |
| `RunTime` | `03:00` | Time of day, hours:minutes in the DC's time zone |
| `EveryDays` | `7` | Days between scheduled runs (1 to 90) |
| `ReportTo` | `[]` | Email addresses that get each run's summary and a link to its report (`{PortalAddress}/admin/stale/runs/<id>`); no account names are in the email |
| `Ous` | `[]` | The only OUs a `Disable` or `Move` run acts in (required for those); a report-only run looks here too, or at the whole domain when empty |
| `MoveTo` | | The OU a `Move` run moves stale accounts to (required for it); what's there already is left alone |
| `WarnDays` | `14` | Days between emailing a user that their account will be disabled or moved and doing it (0 to 90; 0 doesn't warn). Users who can't be warned are left alone |
| `MaxChangesPerRun` | `50` | The most accounts one run warns, disables or moves (1 to 500); the longest unused go first, the rest wait |

- **The last sign-in.** The list searches with `lastLogonTimestamp`, which Active Directory updates only every 9 to 14 days,
  so it never misses a stale account but can list one that signed in lately. Where it's cheap SHIP then asks for the exact
  one: with one DC the search already read its `lastLogon`; with more, each other DC is asked for each candidate's `lastLogon`
  (with the broker's rights, like a user's Overview, at most 600 reads for the page), and an account any DC saw sign in since
  is dropped (the page says how many), even when another DC didn't answer. Each row says whether its date is from every DC
  or approximate; a date is only called exact when every DC answered. A `lastLogonTimestamp` of 0 means never signed in, like
  no value at all.
- **Acting on the list** goes through the bulk actions (`Queries`), with their preview, recent sign-in and per-object checks:
  **Disable**, **Move to an OU**, **Add a note to the description** (appended, never replacing it; needs `description` in
  `Queries:BulkAttributes`) and **Delete**, offered only while `AdminLifecycle:AllowDelete` is on and the AD Recycle Bin is,
  so each one can be restored, after one more confirmation. Deleting follows Delete's rules (never the admin's own account,
  critical, protected-from-deletion objects or ones holding anything, such as BitLocker keys; protected accounts only as
  `Admin:AllowProtectedAccounts` allows). Every change is the admin's own (S4U) and is audited per object (7361 to 7366).
- **Scheduled runs and their rights.** A run has nobody signed in, so it can't act as an admin through S4U, and the broker's
  own identity (LocalSystem, the DC's computer account) can't be narrowed in Active Directory. So by default a run only
  reports: it writes a report (the latest 12 are kept in `cleanup.json` in the data folder) and emails `ReportTo` a link,
  and an admin acts on it from the report with their own rights. Choosing `Disable` or `Move` lets runs act with the
  broker's rights, which SHIP narrows itself: only accounts under `Ous`; only setting the disabled flag (an exact swap of
  `userAccountControl`, so a change made meanwhile is never undone) or moving into `MoveTo`; never protected (`adminCount`),
  critical or built-in accounts, domain controllers, members of the admin group (`Admin:Group`, which must be found) or
  anything excluded; for a stale sign-in, only once every DC confirmed it (an expired account needs no sign-in check);
  after warning the user `WarnDays` earlier (computers aren't warned); at most `MaxChangesPerRun` a run, each object read
  and checked again right before the change, under the same lock as every other change SHIP makes (see "One change at a
  time"; when another change holds it for 30 seconds, that account and the rest, unwarned ones included, wait for the next run). Every DC is asked about the
  accounts a run could change, longest unused first, leaving out those it would skip anyway (outside `Ous`, protected, or
  a user with no address to warn). A move keeps the account's name exactly as its DN writes it. Runs never delete. **Run
  now** in Settings starts one with the saved settings.
- **Reports** open from the Stale accounts page (Scheduled runs) and from the link in the email. A run reads with the broker's
  rights, so a report shows each admin only the accounts they can read now (the rest are counted, never named), named as
  the admin's own lookup names them (so a `displayName` the Admin policy hides isn't shown), and the listed ones can be acted
  on there like on the page. A report lists at most 1,000 accounts; when a run found more, the
  report and the email say how many aren't listed. If `cleanup.json` can't be saved (event 7653), the email says so and
  has no link, since there's no report to open.
- A user who signs in after the warning is left alone, and their warning is forgotten, so a later spell of disuse warns
  them again. A warning only counts while nobody signed in to the account since it was sent (the run keeps the last sign-in
  it warned about and checks it again in its final read before a change), so someone who signed in once and went quiet again before the next run is warned again rather than
  changed. Warnings older than 180 days don't count and are dropped. If `cleanup.json` can't be read, runs stop (event 7652) rather than
  forget who was warned; fix or delete it.
- If this section can't be used (it breaks its rules), the Stale accounts page and runs are refused (event 2006 / 7644);
  nothing else depends on it.

### Family: kids' accounts

For a household: kids' accounts in their own OUs, linked to their parents, with sign-in hours from named schedules. Admins
get a **Family** page in the console (Manage); with `ParentsCanManage`, parents get **My family** in self-service for their
own kids. None of it is offered in direct LDAP mode (parents' changes run as the parent, which needs S4U on a DC).

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns family accounts on: the Family page, My family (with `ParentsCanManage`) and the scheduler |
| `KidOus` | `[]` | The OUs (sub-OUs included) kids' accounts live in; at least one while it's on. Compared the way LDAP does (`OU=Kids\2C Home` is `OU=Kids\, Home`), and an OU inside another listed one lists its kids once. Nothing outside them is ever treated as a kid, by parents or by bedtime. Keep parents' and admins' accounts out of them: an account inside them is never anyone's parent |
| `ParentAttribute` | `Manager` | What links a kid to their parents: `Manager` (`manager`, one parent) or `Secretary` (`secretary`, a list, so more than one) |
| `ParentsCanManage` | `false` | Parents see My family for the kids that name them: the last sign-in, setting a new password, pausing the account and more time |
| `MaxSignInAge` | `00:15:00` | A parent setting a kid's password must have signed in at most this long ago (1 minute to 8 hours) |
| `MaxExtension` | `03:00:00` | The most time a parent (or admin) may add at once (15 minutes to 12 hours) |
| `Template` | none | A user template from `AdminTemplates` the New kid form uses (its OU, groups and values). Its OU is only offered when it's inside `KidOus`; otherwise the form says so and offers the kids' OUs |
| `UsernameScheme` | `FirstDotLast` | How the New kid form suggests a username: `FirstDotLast` (emma.langley), `FirstLast` or `First` |
| `PasswordPolicy` | `Kids` | The kids' fine-grained password policy, by name. With one applied to the kids (for example a minimum length of 8 and no complexity), simple passphrases work; the Family page offers to create it |
| `Schedules` | School nights (`Sun-Thu`, `07:00` to `21:00`) and Weekends (`Fri,Sat`, `08:00` to `22:00`) | Named windows of whole hours: `Name`, `Days` (three-letter names, single days or ranges, such as `Sun-Thu` or `Fri,Sat`), `From` and `To` (`HH:00`, `To` up to `24:00`). A kid can have several; the hours add up. A window can't run past midnight: use a second one for the next day |
| `TimeZone` | the DC's | The time zone schedules are written in, as a Windows or IANA name (`Central Standard Time`, `America/Chicago`) |
| `Bedtime` | `false` | Lets admins turn on bedtime for a kid (see below), the one part that uses the broker's own rights |

How it works:

- **Who is a kid.** A user account inside `KidOus` that isn't critical, built in, protected (`adminCount`, or a member of a
  protected group), a member of the admin group (`Admin:Group`) or of a helpdesk group (`Helpdesk:Groups`, even while the helpdesk is off). Membership is read from the
  account's token groups with the broker's rights; when it can't be read, or one of those groups can't be found (or the
  `Admin` or `Helpdesk` section can't be used), the account counts as protected and nothing happens to it through family
  accounts. Kids are read with the broker's rights (only inside `KidOus`), so parents need no read rights of their own.
- **Parents.** A parent is someone a kid names in `ParentAttribute` (matched by objectGUID, or the exact DN) who isn't inside
  `KidOus` themselves. Every request reads the kid again and checks all of it: someone who isn't the kid's parent, a kid
  outside `KidOus` and a kid that doesn't exist get the same answer; a protected, admin or helpdesk account is refused. A
  parent can't act on their own account. Every change runs **as the parent** (S4U), so Active Directory decides too: on
  each kids' OU, use **Delegate control** with the **Family** preset for the parents' group. It grants exactly what My family
  does: Reset Password; reading and writing `logonHours` and `userAccountControl`; reading `lastLogonTimestamp` and
  `lockoutTime`. Writing `userAccountControl` also covers other account options, which the wizard warns about; SHIP only
  ever switches the disabled flag, swapping the exact value it read. A change with nothing to write (more time the hours
  already allow, pausing a kid bedtime already disabled) still needs that right: SHIP reads `allowedAttributesEffective` as
  the parent first, and only then saves what it remembers.
- **Passwords.** A parent sets a kid's password (no "must change": kids get one they can remember), with a recent sign-in.
  It follows SHIP's password rules strictly (with `PasswordRules:RejectAccountNames`, the kid's username, display name,
  first name and surname are kept out), and the checklist shows the kid's own rules (their fine-grained policy's, read
  with the broker's rights and never named, or the domain's). "Suggest a passphrase" makes four short words and a number,
  such as `Otter-Lamp-Brick-Kite-47`: about 47 bits, from the EFF's short word list (without months, seasons, names and
  words that don't suit kids).
- **The pages** show Locked out from `msDS-User-Account-Control-Computed`, so a lockout that ran out doesn't show (only
  when that can't be read, from `lockoutTime`). A kid whose hours SHIP doesn't manage shows Any time only when `logonHours`
  doesn't limit them; hours set elsewhere show as set outside SHIP. Admins remove a kid's last parent with Remove parents.
- **Pausing** disables the account now and remembers who paused it; unpausing enables it again. Only an account paused here
  can be unpaused here: one an administrator disabled stays disabled, and a pause ends when someone else enables the account.
- **Schedules** (admins, from the Family page): named schedules, custom hours (the Account tab's grid, in the admin's time
  zone) or any time, written to `logonHours` as the admin. Active Directory keeps `logonHours` in UTC, so a schedule's value
  depends on the time zone's offset; SHIP works it out for the current UTC week from that week's real dates (each day with
  its own offset, so the week daylight saving time starts or ends is right too), and the scheduler writes it again when
  the next week's value differs. A UTC hour is only allowed when all of it is (time zones half an hour off UTC lose the
  partial hours at each end). These background writes run as the admin who set the hours (S4U), checked again first (still
  in the admin group); one who can't is reported on the Family page and nothing is written. Hours changed outside SHIP
  (ADUC) are left alone (event 7667) until an admin applies them again: more time can't be granted or ended meanwhile, and
  bedtime stops following the schedule (an account it disabled stays disabled until then).
- **More time.** A parent (or admin) adds "30 more minutes" or "until 22:00 tonight", at most `MaxExtension` from now, to a
  kid whose hours SHIP manages: the hours it needs are added to `logonHours` as them. When it ends (to the minute), the
  scheduler writes the schedule back, as the person who granted it, after checking they're still the kid's parent (or
  still an admin); if they aren't, it isn't taken back and the Family page says so. Granting more time doesn't change who
  the week's rewrites run as. SHIP saves what it has to take back before it changes anything, so a restart never forgets it.
- **Bedtime** (only while `Bedtime` is on, and only for kids an admin turned it on for): for apps that don't follow
  `logonHours` (most LDAP-based apps), the broker disables the kid's account when their hours (or more time) end, and
  enables it again when they start. Like scheduled cleanup, nobody is signed in to act as, and the broker's own identity
  can't be narrowed in Active Directory, so these use the broker's rights and SHIP narrows them itself to exactly this:
  accounts inside `KidOus` that pass every check above (read again right before each change), only the disabled flag
  (swapped on the exact value read), and enabling only an account bedtime disabled itself and that isn't paused (one someone
  else disabled before bedtime is never touched). It saves that it's about to disable an account before it does, so it
  never forgets one it disabled; if the broker stops in between, it leaves the account disabled (the Family page says so)
  rather than risk enabling one someone else disabled. While one of the kid's schedules is gone from the settings, bedtime leaves the account as it
  is and the Family page says so. Turning bedtime off for a kid enables what it disabled. Turning family accounts off stops
  the scheduler, so enable any kid still at bedtime by hand.
- The scheduler checks every minute (and right after a change), under the same lock as every directory change from the
  portal. What it remembers is in `family.json` in the data folder, saved after each kid; if that can't be read, family
  changes and the scheduler stop (event 7662) rather than forget what to take back. Fix or delete it. It remembers at most
  500 kids (those with hours, bedtime, a pause or a problem); a change that would need more is refused (event 7674).
- If this section can't be used (it breaks its rules), every family request is refused (event 2006) and the scheduler
  stops; My family's tile just doesn't show, and nothing else depends on it.

### Reports: enrollment and usage

The console's **Reports** page (Investigate) is read only, for admins, over what they can read, and every report downloads
as CSV (cells that start like a formula are prefixed with an apostrophe).

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Shows the enrollment and usage reports |
| `MaxUsers` | `2000` | The most users the enrollment report looks at (100 to 20000); more say so, and an OU or group narrows it |
| `MaxEventsScanned` | `50000` | The most of SHIP's events the usage report reads (1000 to 200000), newest first |

- **Enrollment**: for the whole domain, an OU or a group (nested members too), how many enabled users have a recovery email,
  an authenticator app, security questions and a push channel, and at least one way to recover, in total and per OU. Users
  are found as the admin (S4U); whether each has an authenticator, answers or a push channel is read the way a user's page
  reads it, and only counted. A method counts only when recovery could use it: an authenticator SHIP can read, at least as
  many usable answers as `SecurityQuestions:QuestionsToAsk`, a push destination on a channel that's on. One that's stored
  but can't be read (damaged, or a store that fails) counts as not set up, and the user as not fully readable. Methods
  turned off here are listed as not in use.
- **Usage**: per day (UTC) for the last 7, 30 or 90 days, from SHIP's activity log: sign-ins (1001, 1101, 1201, 1209, and 1211, which also counts as a method set up),
  refused sign-ins (1002, 1102, 1103 and 1105 with Microsoft, and 1202 for a refused authenticator code), passwords reset with
  Forgot password (6006), accounts created (4001) and methods set up (1203,
  1211, 6104, 5104, 6403). It needs `History:Activity` and a broker (not direct LDAP mode).
- **Passwords expiring** in the next 14 days is the built-in query (so it follows `Queries`), shown without bulk actions,
  and **Stale accounts** counts what the Stale accounts page finds with the cleanup settings' rules.
- Each look is recorded (event 7657); refusals are 7659.


### People: finding colleagues

Signed-in users search the directory by name, email address, job title and so on, and open a card with the person's
details, photo, manager chain and direct reports. It replaces PWM's People Search.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns people search on for every signed-in user |
| `SearchBases` | `[]` (the whole domain) | Distinguished names of the OUs to search, sub-OUs included. People outside them are never shown, not even as someone's manager |
| `ExcludeDisabled` | `true` | Leaves out disabled accounts |
| `ExcludeGroups` | `[]` | Groups (sAMAccountName or distinguished name) whose members never appear, nested membership included, for example service accounts. Membership through the primary group (`primaryGroupID`, which AD leaves out of `memberOf`) counts too. If a group can't be found, or the primary groups nested in it can't be worked out, searches are refused (events 9004, 9006) rather than show its members |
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

### AppTiles: app tiles on Home

Links to the household's or office's other apps (Jellyfin, Immich, Vaultwarden, the router...) shown on everyone's Home
page under SHIP's own tiles, grouped by category, each opening in a new tab. Like PWM's shortcuts, but per group. Admins
edit them in Settings, App tiles.

| Setting | Default | Meaning |
|---|---|---|
| `Tiles` | `[]` | The tiles, in the order Home shows them (at most 60), each written as below |
| `AllowPrivateNetwork` | `false` | Allows plain http links to apps on the home network (a private address such as `http://192.168.1.20:8096`, or a home-only name such as `http://nas.local` or `http://jellyfin:8096`), and lets the portal fetch a site's icon from a private address. Links to the internet always need https |

Each tile:

| Setting | Default | Meaning |
|---|---|---|
| `Name` | (required) | What the tile is called, at most 40 characters |
| `Url` | (required) | Where it opens: `https://` anywhere but `localhost`, `*.localhost` or a loopback address (those would open on the user's own device), or `http://` to a home address when `AllowPrivateNetwork` is on. Home addresses are private IPv4 addresses (10/8, 172.16/12, 192.168/16, and 100.64/10 as Tailscale uses), IPv6 unique local addresses, single-label names and names ending in `.local`, `.lan`, `.home`, `.home.arpa`, `.internal` or `.localdomain`; never loopback or link-local. Never with a user name or password in it, at most 500 characters |
| `Description` | none | A short line under the name, at most 120 characters |
| `Category` | none | Tiles with the same category are shown together under it. Without any category, Home shows one list; tiles without one go under "Other" when others have one |
| `Icon` | none (the name's first letter) | `builtin:` and one of SHIP's icons (`movie`, `photo`, `music`, `password`, `cloud`, `home`, `wifi`, `router`, `server` and more; Settings offers the list), or the name of an image the portal stored: an upload or the site's own icon (a SHA-256 and an extension, for example `3f…9a.png`) |
| `Groups` | `[]` (everyone) | Groups (sAMAccountName or distinguished name) whose members see the tile, nested membership included, at most 20 per tile and 30 different ones across all tiles (each is a membership check when someone opens Home). Empty shows it to everyone who signs in |
| `UsesPassword` | `false` | The app signs in with the same password (it uses the directory, like Jellyfin's LDAP plugin, DSM or Nextcloud). After a password change, the page lists these apps: "You may need to sign in again to: Jellyfin, Wi-Fi." |

```json
"AppTiles": {
  "AllowPrivateNetwork": true,
  "Tiles": [
    { "Name": "Jellyfin", "Url": "https://jellyfin.example.com", "Description": "Movies and TV", "Category": "Media",
      "Icon": "builtin:movie", "UsesPassword": true },
    { "Name": "Vaultwarden", "Url": "https://vault.example.com", "Category": "Tools", "Groups": [ "Family" ] },
    { "Name": "Router", "Url": "http://192.168.1.1", "Category": "Tools", "Groups": [ "Domain Admins" ] }
  ]
}
```

Who sees what, and what can't go wrong:

- **The broker decides.** Home asks the broker for the signed-in user's tiles (`apptiles.mine`), and the broker checks each
  group the same way as the admin and helpdesk groups (the user's S4U token on a DC, so nested groups count). A group that
  can't be found, or a check that fails (event 8201), counts as one the user isn't in, so a tile is never shown to the wrong
  people by mistake. Each group is checked once per request. Settings shows admins every tile.
- **Links are checked twice.** Settings refuses a link that isn't https (or http to a home address with the setting on), and
  the broker passes on only links that follow the rules, in .NET's canonical form, so what the browser opens is what was
  checked. Tiles open in a new tab with `rel="noopener noreferrer"`. A section that breaks its rules (a hand edit) shows no
  tiles (event 8200) and never breaks Home, sign-in or password changes.
- **Icons never load from elsewhere.** Built-in icons are drawn by the portal. Uploads (PNG, SVG, ICO, JPEG or WebP, at most
  128 KB, PNGs at most 1024×1024 and with nothing after their end, JPEGs read whole from their start to their end
  marker, WebPs with an image chunk) and site icons are kept in the portal's data folder
  (`app-icons`, named by the SHA-256 of their content, at most 500) and served only to signed-in users, with a
  Content-Security-Policy that sandboxes them and loads nothing. SVGs are rebuilt from an allow-list of drawing elements and
  attributes: no scripts, event handlers, styles, links, embedded images or HTML, and references only to the image's own
  parts. DTDs and entities are refused. A tile naming a stored icon the data folder no longer has (policy.json restored
  without the portal's data) shows the name's first letter.
- **"Use the site's icon" is fetched once, by the portal, safely.** Only an admin who signed in recently can ask, and the
  portal reads `AllowPrivateNetwork` as saved (not what's on screen). It fetches over https (plain http only to a home address
  with the setting on), checks every address a name resolves to when it connects (never loopback, link-local such as cloud
  metadata, the cloud metadata addresses that look private (`fd00:ec2::254`, `100.100.100.200`, also in its NAT64 and 6to4 forms), or
  reserved addresses;
  private ones only with the setting on, and on connections of their own), follows at most 3 redirects by hand and checks
  each, uses no proxy or cookies, reads at most 512 KB of the page and 128 KB per icon, tries at most 4 icons (those the page
  names, then `/favicon.ico`), gives up after 15 seconds, and runs at most two fetches at once (events 8212, 8213).
- **The password change never waits on tiles for long.** The list of apps that use the password is worked out after the
  change succeeded, with at most 3 seconds for the group checks (they stop when the time is up); if that fails, the change is still reported as done and the
  list is left out (event 8202).
- Icons uploaded or fetched but never saved in a tile stay in the data folder until removed by hand (the 500 limit bounds
  them).

### Dock: showing SHIP inside a home portal

The home portals (Dock hosts, for example HomePort) that may show SHIP in one of their tabs, and what each may do there
(the [Dock protocol](https://github.com/joshlove007/OwnWaters-Dock)). A host is normally added when its admin presses Connect and a SHIP admin approves
it on SHIP's pairing page (`/connect/dock`); Settings, Docking lists them with **Unpair**. It lives here, not on the portal,
so a change needs a SHIP admin with a recent sign-in and is recorded (event 8001), and a compromised portal can't add one by
itself. The portal adds these origins to its CSP `frame-ancestors`, next to `Ship__Hosting__FrameAncestors`.

| Setting | Default | Meaning |
|---|---|---|
| `Hosts` | `[]` | The paired portals (at most 20), each written as below |

Each host:

| Setting | Default | Meaning |
|---|---|---|
| `Origin` | (required) | The portal's origin only, lowercase, like `https://homepage.example.com`: https, or plain http only to a private or loopback IPv4 address; nothing after the host name. Never an IPv6 literal (a CSP can't name one) |
| `Name` | none | What the portal calls itself. Information only |
| `Capabilities` | `[]` | What it may do: any of `theme`, `navigate`, `sections`, `badge`, `search`, `shortcuts`, `surfaces` (Dock 1.1: SHIP's small pages on the portal's own pages) and `status` (Dock 1.2: account status reads). Anything else is refused; anything not listed is ignored at runtime |
| `Surfaces` | `[]` | With `surfaces`, which of SHIP's surfaces it may show: `account.profile` (the person's profile and photo, on its account page), `account.security` (their password, authenticator, security questions and recovery, on its account page) `admin.user` (a user's status and actions, in its user editor) and `admin.group` (a group's details and links, in its group editor); the two admin ones only with `AllowConsole` too, or the section is refused. Anything else is refused. Missing means none |
| `Search` | `Pages` | What its search covers: `Pages` (SHIP's pages the person may open) or `PagesAndDirectory` (also users, groups and devices, as the signed-in person, for hosts allowed the console) |
| `AllowConsole` | `false` | The admin console and the helpdesk may show there too (never beyond `Ship__Hosting__FrameScope=SelfService`). The pairing page starts with it ticked |
| `AccountPages` | `false` | "Account and password pages": the pages that take a password (sign-in and its steps, change, forgotten and set password, registration) may show there too, and with `AllowConsole` also password resets for others, creating and copying users, kids' accounts and the Settings that don't change trust (below). Missing means `false`, so pairings made before it existed keep sending those pages to SHIP's own window. The pairing page starts with it ticked (and "Everything works inside" with it) for a DNS name over https on SHIP's own site by the Public Suffix List, which SHIP carries: home.example.com and ship.example.com are one site, alice.duckdns.org and bob.duckdns.org aren't (ports may differ). IP addresses, single-label names, names ending in a dot and plain http never count as the same site (Dock §13.1); they start unticked, and the page warns. A list more than 365 days old counts as not known, so nothing is the same site by it; from 180 days admins see "SHIP's public suffix list is over 6 months old; update SHIP" on the pairing page and in Settings, Docking. An admin can still opt in after checking the host. Approving a host that's already paired again starts from its current settings, this one included |
| `FullApp` | `false` | "Everything works inside the portal", with `AllowConsole` and `AccountPages` (and `FrameScope=All`): every page and action of SHIP works there, including all of Settings, setup, Delegate control, BitLocker key search, imports, LAPS and BitLocker reveals, deleting, renaming, restoring and bulk changes, with a code or password asked before dangerous changes. The pairing page shows it once both of the others are ticked; for a new host it starts ticked exactly when `AccountPages` does (https, on SHIP's own site); a broker without the setting isn't offered it. When the broker starts after the update that added it, each pairing made on SHIP's pairing page (it has `PairedBy`) without it gets it written: `true` where the admin had allowed both (recorded, event 8010), otherwise `false`. Entries written by hand stay off |
| `SecurityPhrase` | made up by the broker | With `FullApp`: three words SHIP shows SHIP admins on trust, setup, admin, profile and password pages inside that host, so a look-alike stands out. Made up when missing, when the broker starts and after a hand edit; without one, everything doesn't work inside the host. Change it in Settings, Docking (at most 100 characters). Never sent to a portal |
| `ShowSecurityPhrase` | `true` | "Show the security phrase inside the portal": the banner naming the portal, with the phrase, on those pages. `false` hides the whole banner inside that host (and its note on Settings, Docking); missing means `true` |
| `OpenInside` | `false` | "Always open SHIP inside this portal": a browser tab loading one of SHIP's app pages goes to this portal's SHIP tab instead (below). At most one host may have it, or the section is refused. Missing means `false` |
| `Tab` | `/tab/SHIP` | SHIP's tab, as a path on `Origin`: one leading `/`, no `//`, backslash, space, `?` or `#`; percent-encode anything else (`%20`). At most 200 characters; anything else is refused |
| `PairedAt`, `PairedBy` | none | When and by whom. Information only |

With `OpenInside`, the portal answers a top-level page load (`GET` with `Sec-Fetch-Dest: document`, or the service
worker's `empty` with `Sec-Fetch-Mode: navigate`) of Home, My profile, People, My family, the helpdesk or the admin
console with a short page that says it is going to the portal, offers **Stay here**, and after 3 seconds goes to
`{Origin}{Tab}?at={the page, percent-encoded}`. The target is only ever built from this entry.
Where everything works inside the portal (`FullApp` with both grants), every SHIP page goes, Settings and setup included
(Change password only for someone signed in to SHIP); sign-in and its steps, forgotten password or username, registration,
set-password and "Wasn't me" links, surfaces and SHIP's frame and error pages stay. It isn't done for:

- frames, fetches, other methods, files, and every other address (without `FullApp`: sign-in and its steps, passwords,
  setup, email links, surfaces, Settings; always: `/auth`, `/oidc`, `/.well-known`, `/connect`, `/api`, health, metrics);
- pages a host may not open in its frame (above), and the console and helpdesk without `AllowConsole` (or with
  `Ship__Hosting__FrameScope=SelfService`);
- a query with anything besides the app pages' own tabs, searches and filters, so no token, code, `state`,
  `ship_reauth` or link secret reaches the portal's address (`#` fragments aren't carried over either);
- a load whose `Referer` is the portal or SHIP itself (links on either, the small windows SHIP's frame opens);
- the first app page within a minute of signing in on SHIP (the one-use `ship-signed-in-here` cookie; the way back from
  Microsoft has no SHIP `Referer`);
- the same page asked for again within 15 seconds (the `ship-opened-inside` cookie), so the two can't loop;
- after `?standalone=1`, or `dock_standalone=1` (the **Stay here** link, and a portal's "Open in a new window", Dock 1.3
  §9.1), for the rest of the browser session (the `ship-standalone` cookie; `?standalone=0` ends it).

Each change to it is recorded with events 8031 and 8032 (besides 8001).

Without `AccountPages`, these always open in SHIP's own window: every page that takes a password, resetting someone
else's password, creating or copying users, kids' accounts and Settings. With it, they show inside that host (and only
that host: each page's CSP lists only the hosts allowed it), with these on top of SHIP's usual checks:

- Sensitive buttons (password changes and resets, new and copied users, family passwords, authenticator and recovery
  changes, unlock, enable and disable, Settings saves) only take a click a person made, with the frame focused and the
  button in plain sight for at least half a second; otherwise they ask to click again. Where the browser can't say
  whether a button is covered (no IntersectionObserver v2: Firefox, Safari), every such click also asks the person to
  confirm it's them: a code from their authenticator app, or their current password when they have none.
- Inside a frame, a change that needs a recent sign-in (resets for others, changes to protected accounts and the like),
  removing an authenticator app and making new recovery codes also take a current code from the person's authenticator
  app, when they have one (events 1225 and 1226). A code counts for five minutes in that page, and so does a second factor
  given when signing in; removing the app and new recovery codes always take a fresh one. Wrong codes count towards the
  sign-in pause, wrong passwords like a wrong sign-in.
- On a page several hosts may frame (an admin page with a reset button, for example), setting someone else's password
  works in the frame only after the page got a Dock welcome from a host allowed both the console and the account and
  password pages (Dock 1.1 §12.2). Until then, or for any other host, it opens in SHIP's own window as before.
- The portal's log records each such change with the host it was made in (event 8028).

Without `FullApp` (or without both of the other two), these never show inside a host: the setup wizard, "Wasn't me"
links, Delegate control, importing users, BitLocker key search, LAPS passwords and BitLocker keys, deleting, renaming and
restoring objects, bulk changes, and the Settings that change trust: `Dock`, `Admin` (the admin group and
`AllowedNetworks`), `EntraSignIn`, `OidcClients` (apps that sign in with SHIP), `Authenticator`, `AuditForwarding`, `AdminAlerts`, General
(the site and its home portal address), `Notifications` (the portal address emails link to), the broker or Direct LDAP
connection, and Import from PWM. With `FullApp` they do, and before each dangerous change there SHIP asks for a current
authenticator code, or the password without an authenticator app, then checks the grant again (after the last dialog,
right before the change; changes the portal makes itself are authorized again then too) and records it (event
8028). Whatever a host may do, pairing (`/connect`) and the Microsoft sign-in and OpenID Connect endpoints (`/auth`,
`/oidc`) never show inside it. Changing `AccountPages` in Settings, Docking is recorded with events 8026 and 8027, and
`FullApp` with 8033 and 8034, `ShowSecurityPhrase` with 8035 and 8036 (besides 8001). A section that breaks its rules (a hand edit, or `AccountPages` that isn't
`true` or `false`) pairs nothing: framing only ever gets narrower.

**Status reads** (`status`, Dock 1.2 §8.4): a host granted it may read a few facts about accounts from its own pages, in
the person's browser, with their SHIP session (`/api/dock/v1/status`, see [integration-contract.md](integration-contract.md)).
The broker's `dock.status` operation answers. The person's own account is read as them; other accounts only when the host
has `AllowConsole` (within `Ship__Hosting__FrameScope`) and the person is an admin (every account they can read) or on
the helpdesk (accounts in its scope it may act on, never protected ones). Those are read as the person (S4U) in one LDAP
search, an OR of `objectGUID` matches. Whether each is protected (adminCount, or a protected group), ready for recovery
(it has everything its recovery profile needs, as Forgotten passwords' **Check a user** decides) and has an authenticator
app is read with the broker's rights, as the admin and helpdesk pages do. `lockedUntil` (when a lockout began plus how long it lasts) uses the fine-grained
password policy that applies (msDS-ResultantPSO, read with the broker's rights) or else the domain's lockout duration. It's left out when the
duration can't be read, when a policy applies but can't be read (never the domain's duration instead), when a lockout lasts until an admin
unlocks it, and in direct LDAP mode with OpenLDAP. Anything else is left out without an error, and what couldn't be read is left out of that
account's answer (event 8040).
### EntraSignIn: sign in with Microsoft

Adds **Sign in with Microsoft** to the sign-in page, for users synced to Entra ID with Entra Connect. It needs an app
registration in your tenant; [entra.md](entra.md) walks through it.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns Entra sign-in on. It also needs `TenantId` and `ClientId` |
| `SignInAutomatically` | `false` | Tries Microsoft without asking (`prompt=none`) before the portal shows a sign-in page or prompt, so someone already signed in at Microsoft goes straight in. See [entra.md](entra.md#signing-in-automatically) |
| `TenantId` | none | The directory (tenant) ID, a GUID. Only tokens issued by this tenant are accepted |
| `ClientId` | none | The application (client) ID of SHIP's app registration, a GUID. Only tokens issued to this app are accepted |
| `AccountMatching` | `OnPremisesSid` | How a token is tied to an AD account: `OnPremisesSid` (the synced objectSid in the `onprem_sid` claim), `OnPremisesSidOrUserPrincipalName` (the SID when the token has one, else the `upn` claim), or `UserPrincipalName` (the `upn` claim matched exactly to `userPrincipalName`; never `preferred_username`). **Matching by name lets a cloud-only Entra user with the same UPN as an unsynced AD account sign in as it**; it needs `AllowedGroups` and never reaches protected or SHIP admin accounts. See [entra.md](entra.md#how-accounts-are-matched) |
| `AllowedGroups` | `[]` (everyone) | AD groups (sAMAccountName or distinguished name) whose members may sign in with Entra. Nested membership counts. Required when `AccountMatching` can match by name |
| `RequireMfa` | `false` | Only accepts tokens whose `amr` claim contains `mfa`. Needs `amr` added to `optionalClaims.idToken` in the app registration's Manifest (Token configuration doesn't offer it); Conditional Access is the better place to require MFA, and this is a second check |

**Network:** the DC needs outbound HTTPS (TCP 443) to `login.microsoftonline.com`. The broker fetches the tenant's signing
keys from there (`/<tenant id>/v2.0/.well-known/openid-configuration` and the key set it names), keeps them for 12 hours,
and fetches them again early, at most every 5 minutes, when a token is signed with a key it doesn't have yet. If Microsoft
can't be reached it keeps using the keys it has; without any, Entra sign-ins fail (event 1104) and passwords keep working.

How it's protected:

- **The broker checks the token, not the portal.** The portal only passes on the ID token it got from Microsoft. The broker
  verifies the RS256 signature against the tenant's keys, the issuer and `tid` against `TenantId`, the audience against
  `ClientId`, the lifetime (2 minutes of clock skew, issued within the last 10 minutes), and the nonce. Guest and other
  external accounts (tokens with an `idp` claim) are refused, and each token signs in once.
- **Bound to one browser session.** The nonce is derived from the portal session the ticket will belong to, so a token
  copied from somewhere can't open a session for anyone else, not even through a compromised portal.
- **What Windows would check.** No password logon happens, so the broker refuses disabled, expired and locked-out accounts,
  the built-in Administrator, Guest and krbtgt, and computer accounts itself, and sends people whose password has expired or
  must be changed to change it. After 10 refused Entra sign-ins in 15 minutes an account is throttled (shared with password
  sign-in; refused automatic attempts aren't counted). Logon hours and workstation restrictions don't apply.
- **Names are weaker than SIDs.** A match by user principal name never signs in to a protected account (`adminCount=1` or
  a member of a protected group, nested included) or a member of the SHIP admin group, and needs `AllowedGroups`.
- **Recent sign-ins.** The session's sign-in time is the token's `auth_time`, so the admin console's
  `ProtectedActionMaxSignInAge` applies to Entra sign-ins too. Signing in again for a protected action makes Microsoft ask
  for credentials again. A token without `auth_time` never counts as recent (and apps that sign in with SHIP get no ID
  token from such a sign-in), and admins are shown a warning with the steps to add the claim until a token has it (kept in memory until the broker restarts).
- Events 1101 to 1107 record every Entra sign-in and refusal. They name the account (or the Entra UPN when no account
  matched) and never contain the token.

### OidcClients: sign in with SHIP for other apps

SHIP as an OpenID Connect provider, so other apps (HomePort, Grafana, Proxmox) can sign people in with their directory
accounts: the signing key and its rotation, the app registry, sign-in, userinfo and sign-out
([oidc-provider.md](oidc-provider.md)). **Broker mode only:** in direct LDAP mode the issuer
can't be set (event 8414) and Settings says why.

| Setting | Default | Meaning |
|---|---|---|
| `Issuer` | none (off) | SHIP's address as apps know it, exactly the portal's `Ship__Hosting__PublicUrl`, like `https://ship.example.com`: https (http only to `localhost`, `127.0.0.1` or `[::1]`), lowercase, no default port, nothing after the host name, not even a slash. The broker signs for this issuer only. The provider stays off, and no key is made, until it's set |
| `Clients` | `[]` | The registered apps (at most 50), each written as below. Settings, Apps edits them; **New secret** under the list makes each app's secret |
| `KeyAnnouncePeriod` | `7.00:00:00` | After **Prepare next key**, how long the next key is published before **Switch now** is allowed, so apps that pin keys can add it (1 minute to 90 days) |
| `RetiredKeyPeriod` | `1.00:00:00` | After **Switch now**, how long the replaced key stays published so tokens it signed can still be checked (1 hour to 30 days). The ID tokens SHIP signs live 5 minutes |
| `EmailVerified` | `false` | Tell apps that directory email addresses are verified (`email_verified`). Turn it on only if you check them yourself |

Each app:

| Setting | Default | Meaning |
|---|---|---|
| `ClientId` | (required) | What the app sends as `client_id`: letters, digits, `.`, `_`, `~` and `-`, starting with a letter or digit, at most 64. Unique, ignoring case |
| `Name` | (required) | What the app is called |
| `RedirectUris` | (required) | The app's callback addresses, compared exactly (at most 10): https only, or plain http to `localhost`, `127.0.0.1` or `[::1]` while setting an app up. No wildcards, no fragment, no user name |
| `PostLogoutRedirectUris` | `[]` | Where the app may send people after signing out, same rules |
| `BackchannelLogoutUri` | none | Where SHIP will tell the app someone signed out (https only). Not used yet |
| `AllowedGroups` | (required) | Who may use the app: groups (sAMAccountName or distinguished name, nested membership counts), or `everyone` on its own for everyone who may sign in to SHIP. Never empty, so an app is never open to everyone by accident |
| `AllowedScopes` | `["openid","profile","email"]` | Any of `openid` (always needed), `profile`, `email` and `groups` |
| `GroupClaimFilter` | `[]` | The only groups the app may see in the `groups` claim. Required when `groups` is allowed, so no app learns all of someone's groups |
| `RequireMfa` | `false` | Only sign-ins that proved a second factor may use the app |
| `HomePortal` | `false` | This app is the home portal (at most one app) |
| `DirectoryFeed` | `false` | The app may read the read-only [directory feed](directory-feed.md) (the people and groups its sign-in shows it) with its own client secret and the scope `ship.directory.read`, for apps that keep their own user list. One switch in Settings, Apps; off ends access at the next token and the next read. Needs a client secret and a `GroupClaimFilter` |
| `ClientSecretHash` | none | The SHA-256 (64 lowercase hex digits) of the app's client secret. Only **New secret** sets it: the broker makes 256 random bits, saves their hash, and the portal shows the secret once, then forgets it. Settings refuses any other hash, so a secret is never chosen or typed. A hash of a value that random isn't itself a secret, so it lives here. To change an app's client ID, remove it and add it again with a new secret |

An app without a secret can't sign anyone in. New secret replaces the old secret at once. Events 8410 to 8416 record
every app added, changed or removed and every new secret, naming the admin (never the secret or its hash; event 8001, like any settings change, shows the new hash, which isn't a secret).

**The signing key.** The broker makes an RSA-3072 key for RS256 in the DC's machine key store, non-exportable like the
channel key, the first time the provider needs one once `Issuer` is set; later starts use it again. The portal never
sees its private half: it only gets the public keys, and asks the broker to sign. `oidc-keys.json` in
`C:\ProgramData\SHIP Broker` says which key is current, announced or retiring (it holds names and thumbprints, nothing
secret). Each key's `kid` is its [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) JWK thumbprint, which is also what
apps pin. There's no backup, on purpose: a rebuilt DC makes a new key (event 8404) and apps that pin keys pin it again,
just as a reinstalled broker has to be paired again.

The portal publishes the public keys at `/oidc/jwks` and discovery at `/.well-known/openid-configuration`, only while
`Issuer` is exactly its `Ship__Hosting__PublicUrl`; Settings, Apps shows both addresses and the keys' thumbprints.

**Rotating it** takes two steps in Settings, Apps, Signing key, each by an admin with a recent sign-in: **Prepare next key** publishes a new key next to
the current one straight away (event 8401), and **Switch now**, allowed once it has been published for
`KeyAnnouncePeriod`, makes it the one that signs (event 8402). The replaced key stays published for `RetiredKeyPeriod`,
then is deleted (event 8403). Only one key is announced at a time.

**What it signs.** Only ID tokens, and only ones it builds itself (`oidc.idtoken.sign`, which `/oidc/authorize` uses): the header is always `{"alg":"RS256","typ":"JWT","kid":...}` with the current key, the issuer is
`Issuer`, `sub` is the account's objectGUID from the broker's own session ticket, `aud` is a registered app with a secret,
and `amr`, `acr` (`mfa` or `pwd`) and `auth_time` come from the ticket. The portal can only name the app and pass on its
redirect URI and scopes (checked against the registration exactly), `nonce`, `max_age`, `acr_values` and `id_token_hint`; a request carrying anything else, such as claims or a header, is refused. `max_age=0` is never met by an existing sign-in (the portal signs the person in again and then asks with the time since). No
password logon happens, so the broker reads the account's state each time, as for a Microsoft sign-in: an expired or
locked-out account gets nothing, a password that must be changed sends the person to sign in again, and a state that can't
be read is never a yes. The account must be in the app's `AllowedGroups` (a membership that can't be read is never a "no", and never a "yes" either), and
`RequireMfa` or `acr_values=mfa` needs a second factor. The claims of the granted scopes are read then too
([oidc-provider.md](oidc-provider.md#what-the-app-is-told)). Tokens live 5 minutes. Events 8420 to 8428.

**Userinfo** (`oidc.userinfo`) reads nothing on the portal's word alone: with each ID token the broker issues a random
proof for that person, app and scopes, keeps only its hash, in memory, for 7 minutes (at most 20 a person), and refuses a userinfo request
without it (event 8425). A broker restart forgets them, so apps sign in again. It then reads the account and the app's
groups as they are now. Sign-out (`oidc.logout`) only checks the app's hint and exact sign-out redirect URI.

**When something's wrong** nothing falls back to a weaker key: an `oidc-keys.json` that can't be read or is damaged is
left alone and nothing is signed until it's fixed (event 8405; delete it to start over with a new key, and apps pin the
new one). So is a key whose thumbprint isn't the one the file lists. The broker tries again at most every 30 seconds after
any such problem. A key the file names but the key store doesn't have at all is dropped; if it was the current one, the announced key
takes over, or a new one is made (event 8404).

### AuditForwarding: sending audit events to syslog

Besides the Application log, the broker can send its audit events to a syslog server (a SIEM, Graylog, rsyslog, Wazuh) as
[RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) messages, over TLS (RFC 5425), TCP (RFC 6587, octet counted) or UDP
(RFC 5426). In [direct LDAP mode](ldap.md) the portal sends the events of the broker logic it runs the same way.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Forward events. Needs `Host` |
| `Host` | none | The syslog server, by name (for TLS, the name on its certificate) or IP address. Loopback and private addresses are fine; link-local (such as 169.254.169.254), multicast, broadcast and unspecified addresses are refused, here and again for every address a name resolves to when the broker connects. It tries the allowed addresses in turn until one connects (for UDP too) |
| `Port` | `6514` for TLS, `514` otherwise | The server's port |
| `Protocol` | `Tls` | `Tls`, `Tcp` or `Udp`. TLS needs 1.2 or later and checks the server's certificate; UDP can lose messages without anyone knowing |
| `CaCertificate` | none | TLS only. The PEM of the CA that issued the server's certificate, when the DC doesn't trust it already. The chain must lead to it, the certificate must be for server authentication (a client authentication or code signing certificate from the same CA is refused), and the name must match |
| `CertificatePin` | none | TLS only. The SHA-256 of the server's public key (SubjectPublicKeyInfo), as 44 characters of base64 (a `sha256/` prefix is fine) or 64 hex digits. When set, only that key is accepted, whoever issued the certificate and whatever name it has. `openssl x509 -in server.pem -pubkey -noout \| openssl pkey -pubin -outform der \| openssl dgst -sha256 -binary \| base64` prints it |
| `MinimumSeverity` | `Information` | `Information` (everything), `Warning` (refusals and problems), `Error` or `Critical` |
| `EventIds` | `[]` (every event) | Only these IDs or ranges, such as `"7005"` or `"7000-7999"` (plain numbers, 1 to 65535) |
| `Facility` | `AuthPriv` | The syslog facility: `Auth`, `AuthPriv`, `LogAudit` or `Local0` to `Local7` |
| `QueueSize` | `10000` | How many events wait while the server can't be reached, the one being retried included (100 to 100000) |

**What a message holds.** Every event with an ID from the [table below](#7-event-ids), as the event log shows it, with the
request's lines as structured data: `<PRI>1 TIMESTAMP HOSTNAME ship-broker PROCID EVENTID [ship@32473 eventId="7005"
level="Warning" outcome="failure" operation="admin.users.unlock" actor="ann" actorSid="S-1-5-21-..." targets="<objectGUID>,
<SID>" client="203.0.113.7"] message`. `outcome` follows the level: `success` for information, `failure` for warnings
(refusals), `error` for errors. `client` is the browser's address when the portal vouched for it (requests that can lead
to a security notice, and admin console and helpdesk requests from an explicit `Ship__Hosting__TrustedProxyNetworks`).
Parameter values are escaped as RFC 5424 asks (`"`, `\` and `]`), line breaks in messages become spaces, and a message
longer than 8 KB loses targets first (`targetsOmitted` says how many) and then the end of its text. Nothing else the event
was logged with is sent, nor exception details, so messages never hold a password, code, token or attribute value (the
event log's never do either, and a test checks every message SHIP can log for names that look like secrets).

**When the server can't be reached** events wait in memory, in order, up to `QueueSize`; past that the oldest are dropped
and counted. Event 8301 says why the server couldn't be reached (again every 10 minutes while it lasts), 8302 how many
events were dropped (at most once a minute), and 8303 when the server answers again. The broker tries again after 1
second, then up to once a minute. Logging never waits for the server. The portal's `/metrics` shows the totals
(`ship_audit_events_forwarded_total`, `ship_audit_events_dropped_total`). Events waiting when the broker stops, or when
forwarding is turned off, aren't sent; the event log still has them.

**Send test event** (in Settings) sends one message with the saved settings, on a connection of its own, with event ID
8306 and `outcome="test"`, and shows the result. It changes nothing and doesn't use the queue; events 8304 and 8305 record
that an admin sent one and whether it failed. It works before `Enabled` is turned on, so the server can be checked first.
### AdminAlerts: telling the admins

On by default: changes to privileged groups, and the broker being offline. Lockout storms and recovery abuse are off until
you turn them on. Settings are under **Admin alerts**.

| Alert | When |
|---|---|
| `GroupChanges` | Someone is added to or removed from a privileged group, however it was done (ADUC too): Domain, Enterprise and Schema Admins, Administrators, Account, Server, Print and Backup Operators, Group Policy Creator Owners, Key and Enterprise Key Admins (all found by SID, so renaming hides nothing), DnsAdmins and the admin group. Nested and primary-group members count. Also when a watched group disappears. |
| `LockoutStorms` | `LockoutStormAccounts` (5) or more accounts locked out within 15 minutes. It catches noisy sprays and brute force, not a careful spray that stays under the lockout threshold. At most once an hour. |
| `RecoveryAbuse` | `RecoveryAbuseAttempts` (30) or more refused password recovery attempts within an hour. At most once an hour. |
| `BrokerOffline` | The portal hasn't had the broker for 5 minutes, or the broker dropped 3 times in 15 minutes. **Webhook only**: the portal can't send email or push without the broker. It says so again when the broker is back. |

Membership is compared every minute, so someone added and removed again between two looks isn't noticed: Active
Directory's own auditing (events 4728, 4732, 4756) sees every change. The first look at a group only notes who is there, and
a group with more than 5000 members isn't compared (event 7703). Turning an alert, `Email`, `Push` or the webhook off (or
changing its address) is itself an alert, sent the way alerts went before; with the webhook secret removed, only email and
push can say so.

`Email` sends to the members of the admin group (their `mail`, or recovery email) and `Push` to those with a push
channel. A change to the group is sent to who was in it before as well as after.

`WebhookUrl` gets a JSON POST (`id`, `source`, `kind`, `title`, `message`, `at`; messages name accounts) and is used only
once the webhook secret is set in Settings. The same address rules as push servers apply, with `AllowPrivateNetwork` for a
webhook at home. The portal keeps its own encrypted copy of the address and secret, to report the broker being offline, and
forgets it when the broker is unpaired. To verify a request, use the raw bytes of the body, refuse timestamps more than 5
minutes away from now, and compare in constant time:

```python
expected = "sha256=" + hmac.new(secret, timestamp.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(expected, signature) and abs(time.time() - int(timestamp)) <= 300
```

Alerts are event 7700, one that couldn't be sent 7701, a check that failed 7702. What was last seen is kept in `alerts.json`
beside `reminders.json` (in direct LDAP mode only in memory, so a change made while the portal was stopped is missed). Direct
LDAP mode watches Active Directory and Samba, not OpenLDAP.

### AppAccounts: the app accounts OU and group

The broker writes this section itself; there is no Settings page for it, and there is no need to edit it.

```json
"AppAccounts": { "Ou": "3f0f6c2e-6a55-4a41-9f0e-3c1c6c6f2b11", "Group": "8b2a1d7c-0c0e-4a1a-9d55-6f3f2a9e4c20" }
```

| Setting | Default | Meaning |
|---|---|---|
| `Ou` | none | objectGUID of the `SHIP Apps` OU. Every account inside it is refused at sign-in (see [Accounts that can't sign in](#accounts-that-cant-sign-in)) |
| `Group` | none | objectGUID of the `SHIP App Readers` group. Its direct members are refused too |

SHIP records each one **when it creates it**: the OU when an OU called `SHIP Apps` is created at the top of the domain,
the group when a group called `SHIP App Readers` is created in that OU without members (event 8060, or 8061 if it
couldn't). **Connect an app** creates both before it makes the first account. An OU or group that was already there is never
taken because of its name, since everything inside would stop being able to sign in: Connect an app then says so and makes
nothing, until you rename or delete it, or write its objectGUID here yourself. When a recorded object has been deleted,
Connect an app creates and records a new one and says so.

This applies the same way on a Windows broker, on the Linux broker (in its `policy.json`) and in direct LDAP mode (in
`/config/policy.json`). OpenLDAP uses the entry's `entryUUID`. A directory that sets the OU and group up itself, as SHIP
Directory does, has to write this section too, or its app accounts are not refused.

**The record doesn't travel on its own.** A new or replaced broker (Windows to Linux, say) starts with its own
`policy.json`, and direct LDAP mode with `/config/policy.json`. Direct LDAP mode never writes this section, because it can't
create the OU or group. Copy the `AppAccounts` section from the old file, or add it with the two objectGUIDs
(`Get-ADOrganizationalUnit -Filter "Name -eq 'SHIP Apps'"` and `Get-ADGroup ship-app-readers` show them; in OpenLDAP use
`entryUUID`). Until then the app accounts can sign in to SHIP, and the admin console warns about it whenever it finds a
`SHIP Apps` OU at the top of the domain or a `SHIP App Readers` group with neither on record.

A value here that isn't an objectGUID refuses **every** account, so that a typo can't let an app account in. A broker older
than this section refuses everything while it is in the file, so remove it before going back to one.

### DirectLdap: direct LDAP mode only

Only in [direct LDAP mode](ldap.md), where the portal reaches the directory itself with a service account and its policy is
`/config/policy.json` in the portal's config folder. A broker on a DC doesn't know this section and refuses it.

| Setting | Default | Meaning |
|---|---|---|
| `AdminOus` | `[]` (the console only looks) | Distinguished names of the OUs, sub-OUs included, whose accounts the admin console may change (reset password, unlock, enable, disable, clear security questions, reset authenticator app) with the service account's rights. Changes to anyone else are refused (event 3207) |
| `ProtectedGroups` | `[]` | Groups (sAMAccountName, or cn in OpenLDAP, or distinguished name) whose members, nested ones included, count as protected accounts like `adminCount=1`. Members of the admin group always count. If one can't be found, every account counts as protected until it can (event 3206) |
| `RecoveryEmailAttribute` | none (`otherMailbox` in Active Directory and Samba, none in OpenLDAP) | The attribute that holds users' recovery email address, wherever SHIP reads or writes `otherMailbox` |

### Importing settings from PWM

Settings has an **Import from PWM** page. Upload PWM's `PwmConfiguration.xml` (PWM 2.0; 1.9 files mostly work too, up to
2 MB) and SHIP shows which of its settings the file would set, with the value SHIP has now, and every PWM setting it read
but doesn't import, with the reason. Pick what you want and select **Import**: each section is saved through Settings like
a change made by hand, with the same checks, the same refusal of a section changed meanwhile, and event 8001 for each
section saved. The site name, accent color and logo are saved like the General page saves them. Nothing is saved by
reading the file. It adds no settings to `policy.json`.

| PWM | SHIP |
|---|---|
| `challenge.enable`, `challenge.randomChallenges`, `challenge.requiredChallenges` | `SecurityQuestions`: `Enabled`, `Questions` (the default language's admin-defined questions), `AllowCustomQuestions` (when PWM let users write their own) |
| `challenge.minRandomsSetup`, `challenge.minRandomRequired` | `QuestionsToSet` and `QuestionsToAsk` (PWM's required questions plus that many random ones; PWM's defaults, 4 and 2, when the file doesn't set them), and `Recovery:CorrectAnswersRequired` (PWM needed every answer right) |
| Each question's `minLength` and `maxLength` | `MinimumAnswerLength` (the longest minimum) and `MaximumAnswerLength` |
| `challenge.caseInsensitive`, `challenge.forceSetup`, `challenge.userAttribute`, `recovery.response.readPreference` | `CaseInsensitive`, `PromptAfterSignIn`, `Storage` and `Attribute` (only when PWM read answers from LDAP) |
| `recovery.enable`, `recovery.queryMatch` | `Recovery`: `Enabled` and `AllowedOus` (everyone, or the bases of match-all LDAP queries) |
| `recovery.verificationMethods`, `challenge.token.sendMethod` | `EmailCode` (`TOKEN`, sent by email), `SecurityQuestions` (`CHALLENGE_RESPONSES`), `Authenticator` (`OTP`), `MinimumOptionalMethods` |
| `challenge.allowUnlock` | `UnlockOnReset` |
| `newUser.enable`, `newUser.createContext` | `Registration`: `Enabled`, `CreateIn`, and `UpnSuffix` guessed from the OU's domain |
| `newUser.email.verification` (on by default in PWM) | `Registration:VerifyRecoveryEmail`: `Required`, so a code goes to the recovery email before the account is created |
| `updateAttributes.enable`, `updateAttributes.form` | `Profile`: `EditableAttributes` (`otherMailbox`, `mobile`) and `PhotoEnabled` (a `jpegPhoto` photo field) |
| `updateAttributes.email.verification` | `Profile:VerifyRecoveryEmail`: `Required`, so a new recovery email is confirmed with a code before it's saved |
| `otp.enabled`, `otp.secret.recoveryCodes` | `Authenticator`: `Enabled` and `RecoveryCodes` |
| `otp.secret.readPreference`, `otp.secret.writePreference`, `otp.secret.encrypt`, `otp.secret.ldap.attribute` | `Authenticator`: `Storage` (`DirectoryAttribute`) and `Attribute`, only when PWM kept unencrypted secrets in LDAP, and never picked for you (see below) |
| `email.smtp.address`, `email.smtp.port`, `email.smtp.type`, `email.smtp.username`, `email.default.fromAddress` | `Mail`: `Host`, `Port`, `Security`, `Username`, `From` and `FromName` |
| Display text `Title_Application`, a background color and a `data:` image in `display.css.customStyle` | General: site name, accent color and logo |
| `pwm.selfURL` (Site URL; `pwm.siteURL` in some files) | `Notifications:PortalAddress` (helpdesk set-password links use it too): the same site without PWM's path (SHIP runs at the root of its site), picked only while SHIP has no address yet |

The preview also says what doesn't carry over and why: password rules (SHIP uses the domain's password policy), the idle
timeout (SHIP's is 30 minutes), code length and lifetime (SHIP's codes are 8 digits for 15 minutes), registration form
fields SHIP's fixed form doesn't have, profile fields other than recovery email, mobile phone and photo, recovery methods
SHIP can't check yet (SMS, attributes, OAuth), phone number checks, authenticators PWM kept in its database or encrypted
with its own key (people set them up again), extra PWM profiles (only the first is imported), other languages, and logos
linked from other sites (SHIP never downloads them).

How it's protected:

- **The broker reads the file, not the portal.** The portal only passes it on, after its own size and antiforgery checks.
  The broker needs an admin with a recent sign-in, like any change, and reads the XML with DTDs and external entities
  refused, size and count limits, and PWM's lenient JSON values parsed strictly (a name written twice, or anything that
  isn't JSON, is refused).
- **Secrets never come across.** Settings that hold secrets (`PASSWORD`, keys, certificates, files, actions, web services)
  are only ever known by name; their values are dropped as the file is read, and the file is wiped from memory afterwards.
  The SMTP password in particular is never imported: enter it on the import page (or later under Mail). Changing the mail
  server needs it entered again anyway. Values of PWM settings SHIP doesn't use are never sent back to the portal, only
  their names. Authenticator secrets aren't in the file at all: offering PWM's attribute as the place to keep them (only
  when PWM stored them there unencrypted) is never picked for you, because PWM usually saved that attribute as the user, and
  SHIP refuses authenticator sign-ins for anyone who can write it. Check that permission first.
- **Nothing less careful is picked for you.** A change is offered but not picked when it would make SHIP ask for less than
  PWM did (a recovery method SHIP can't check was required, which also leaves recovery itself unpicked; mail without
  encryption; registration where PWM checked phone numbers or asked an outside service first; profile
  editing PWM only allowed for some people; question counts when some of PWM's questions aren't imported or it used its own
  sample questions, which also leaves recovery unpicked when it uses questions), when it's a guess (the sign-in domain, or
  PWM's address for emails and helpdesk links, when SHIP already has one), when it would open recovery to the whole domain while SHIP is limited to some OUs, or when the
  save would refuse it (the reason is shown). Recovery isn't offered at all when PWM limited it to a group or an LDAP filter
  that `AllowedOus` can't express.
- **Only the first PWM profile.** For each kind of PWM profile (recovery, challenge, new user, update profile, email), only
  the first in PWM's list is read, and a setting that profile doesn't have counts as PWM's default, never another
  profile's value. The preview names the other profiles.
- **Nothing newer is overwritten.** Each section is saved with the version it had when the file was read, so if someone
  changed it since (in Settings or policy.json), that section is refused and nothing in it is saved; read the file again
  to see the difference. The same goes for the site name, color and logo.
- The preview is kept on the portal for 30 minutes, for the browser session that uploaded the file only.
- Events 8101 and 8102 record each file read and each refusal, naming the admin. Saved changes are event 8001, as always.

To see the same preview on the DC without the portal (nothing is saved):

```powershell
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" import-pwm C:\path\to\PwmConfiguration.xml --dry-run
```

## 6. Mail password

The SMTP password is **not** in `policy.json`. Set it in Settings (Mail, Password: Set or Change), then use **Send test
email** there, which shows the mail server's error if it fails. Or store it from an elevated PowerShell window on the DC,
then send a test message:

```powershell
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" mail set-password
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" mail test you@example.com
```

`set-password` asks for the password twice without showing it, encrypts it with DPAPI for this machine (plus SHIP's own
entropy) and saves it as `mail-password.bin` in `C:\ProgramData\SHIP Broker`, readable only by SYSTEM and Administrators.
The service picks up a new password on its next message; no restart needed. To remove it, use Clear in Settings or delete
that file. Settings never shows the password, only whether one is set.

The password is tied to the server it was entered for: a fingerprint of `Host`, the port, `Security` and `Username` is
encrypted together with it in `mail-password.bin` (replaced in one step on every save), and the password is never sent
anywhere else. So whoever can change the Mail settings can't point them at their own server and collect the stored
password. Changing any
of those four in Settings needs the password entered again in the same save. If they're changed in `policy.json` by hand,
mail that needs the password stops (event 8008, and Send test email says why) until the password is entered again.
Passwords stored before this check existed have no fingerprint, so enter the password once more after upgrading (an old
`mail-password.endpoint` file is removed then). `mail test`
sends a test message with the current `Mail` settings and prints the server's error if it fails.

## Backups

**Settings > Backup** writes an encrypted copy of what a rebuilt domain controller's broker needs: **Back up now**, or a schedule.
The files go to `C:\ProgramData\SHIP Broker\backups`, or a local folder you name; copy them to another machine. Make the key
pair and set the public key as described for the [Linux broker](linux-broker.md#backups).

In a backup: `policy.json`, the authenticator key, the security answer pepper, the saved SMTP password and push tokens, per-user
authenticators, passkeys, answers and push destinations, and the queries, reminders, cleanup, family, offboarding, admin alert and invite files. The secrets are unsealed
from DPAPI into the encrypted file and sealed again by whichever DC restores it. Not in it: the "Sign in with SHIP" signing keys,
the pairing with the portal, the session and "Wasn't me" keys and used-link lists. Active Directory itself is backed up your
usual way.

To restore, in an elevated prompt, with the private key outside the data folder:

```powershell
Stop-Service "SHIP Broker"
.\ship-broker.exe restore C:\temp\ship-backup-20260101-023000Z.shipbak C:\temp\backup-private.pem
Remove-Item C:\temp\backup-private.pem
Start-Service "SHIP Broker"
```

It lists what's in the backup, asks before changing anything, and copies what's there now to `before-restore-...` in the data
folder. Restore only backups from a place you trust. As on the [Linux broker](linux-broker.md#backups), a restore keeps your
stronger "Confirm it's you" choices and says so, and a policy with the old `RequireFreshSignIn` name restores as usual.

## 7. Event IDs

The broker writes to the Windows **Application** event log, source *SHIP Broker*. Each feature has its own range. Messages
name accounts, attributes and outcomes; they never contain passwords, codes, tokens or attribute values.

Every event written while the broker handles a request from the portal also carries, before its message, the request's
operation and who and what it was about, one per line: `Operation: admin.users.unlock`, `Actor: ann` and `ActorSid: S-1-5-21-...`
(the signed-in account, or the account whose password was just checked), and `Targets:` with the objectGUIDs and SIDs of
the objects the request read to act on (the account a sign-in, password change or recovery is for; the user, group,
computer or OU an admin action is about, and a new object first; when one request changes several objects, such as a
bulk action, a move or a membership change, each one's events name that object and what it's changed with, at most 250
identifiers). The Activity page and each
object's SHIP activity find events by these lines, never by the message text, which can hold what someone typed. Looking at
an object's history or activity doesn't name it as a target.

| ID | Level | Meaning |
|---|---|---|
| **1000s** | | **Sign-in and passwords** |
| 1001 | Information | Signed in with a password |
| 1002 | Warning | Sign-in refused, with the reason (wrong password, unknown or disallowed account, throttled, password must be changed). "Account may not use SHIP" is the built-in Administrator, Guest or krbtgt, a computer account or a disabled account (see [Accounts that can't sign in](#accounts-that-cant-sign-in)) |
| 1004 | Warning | Windows refused the sign-in for a reason other than a wrong password (disabled, locked out, logon hours), with the Windows error |
| 1005 | Information | Password changed by its owner |
| 1006 | Warning | Password change refused, with the reason |
| 1007 | Warning | Windows refused the password change with an unexpected error |
| 1008 | Error | The Windows (S4U) logon for an account resolved to a different account, so the request was refused. Usually another account's UPN equals `name@<AD DNS domain>` |
| **1100s** | | **Sign in with Microsoft Entra ID** |
| 1101 | Information | Signed in with Entra ID, with how the account was matched |
| 1102 | Warning | Entra sign-in refused for an account (or an Entra UPN), with the reason (no matching AD account, account may not use SHIP, expired, locked out, password must be changed, protected account matched by name, not in `AllowedGroups`, no MFA, throttled) |
| 1103 | Warning | An ID token was rejected, with the check it failed (signature, issuer, tenant, audience, lifetime, nonce, guest account, already used) |
| 1104 | Error | The tenant's signing keys couldn't be fetched from `login.microsoftonline.com`, including the exception |
| 1105 | Warning | An Entra sign-in arrived while `EntraSignIn` is off or its settings can't be used |
| 1106 | Warning | A group in `EntraSignIn` `AllowedGroups` wasn't found |
| 1107 | Warning | At startup: `EntraSignIn` is turned on but its settings can't be used (for example name matching without `AllowedGroups`), so it stays off |
| 1108 | Warning | Entra sign-in refused because the account's state can't all be read (`msDS-User-Account-Control-Computed`, `userAccountControl`, `accountExpires`, `pwdLastSet`; in direct OpenLDAP mode, no password policy SHIP can read, a `pwdChangedTime` that isn't a time, or a `pwdStartTime`/`pwdEndTime` it can't parse): lockout, expiry and password state would otherwise be guessed |
| **1200s** | | **Authenticator apps** |
| 1200 | Information | A password (or Microsoft) sign-in checked out and now waits for a code from the authenticator app, or for one to be set up |
| 1201 | Information | A sign-in finished with a code from the authenticator app |
| 1202 | Warning | A sign-in's code was refused, with the reason (wrong, already used, paused, expired or from another browser session, the stored authenticator can't be used) |
| 1203 | Information | A user set up an authenticator app in My profile, with where and in which format it's stored |
| 1204 | Information | A user removed their authenticator app |
| 1205 | Information | A user created new recovery codes |
| 1206 | Warning | Setting up, removing or new recovery codes refused, with the reason (old sign-in, wrong code, required by the policy, the store refused) |
| 1207 | Warning | Codes for an account are paused after too many wrong ones, at sign-in or during recovery |
| 1208 | Error | An account's stored authenticator can't be used (damaged, an unknown or encrypted PWM value, the authenticator key doesn't fit, or the portal saw one that the broker no longer has); an admin can reset it |
| 1209 | Information | A sign-in finished with a recovery code, with how many are left |
| 1210 | Information | Someone who must use an authenticator signed in without one, before `EnrollmentDeadline` |
| 1211 | Information | A user set up an authenticator app while signing in, because the policy requires one |
| 1212 | Error | An account's authenticator wasn't trusted because Active Directory lets the account write its own authenticator attribute, so anyone with its password could replace, clear or roll it back: the sign-in was refused, or recovery didn't use it. Remove that permission |
| 1213 | Warning | Active Directory refused writing the authenticator attribute, with its result code |
| 1214 | Information | A code from the authenticator app was accepted during password recovery, with the profile |
| 1215 | Warning | A code from the authenticator app was refused during password recovery, with the reason (wrong or used code, none set up, profile without it, paused, unknown or ineligible account) |
| 1216 | Warning | An admin couldn't reset a user's authenticator because the store refused |
| 1217 | Error | Whether an account is an admin who must use an authenticator couldn't be worked out, so it was treated as one |
| 1218 | Error | Reading an account's authenticator at sign-in failed, so the sign-in was refused |
| 1219 | Error | Reading an account's authenticator during recovery failed, so it was treated as not set up |
| 1220 | Error | The admin console couldn't read whether a user has an authenticator app |
| 1221 | Error | A sign-in was refused because the `Authenticator` settings (or `policy.json` as a whole) can't be used and may ask for a code at sign-in, naming the account |
| 1222 | Warning | Authenticator apps are on but the authenticator key didn't exist when the broker started: expected before anyone set one up, otherwise everyone's authenticators were lost with it (also shown in Settings) |
| 1223 | Error | Portal: `authenticators.json` (the accounts it saw with an authenticator) can't be read, so it was set aside and nothing is remembered |
| 1224 | Warning | Portal: `authenticators.json` couldn't be saved; the change is kept in memory and saved with the next one |
| 1225 | Information | Someone confirmed a sensitive change made inside a home portal's frame with a code from their authenticator app, or with their password when they have none |
| 1226 | Warning | A code to confirm a change made inside a home portal's frame was refused, with the reason (wrong, already used, paused, none set up or can't be read) |
| **1300s** | | **Password rules** (SHIP's own rules for new passwords, 1300 to 1349) |
| 1300 | Information | A new password breaks the [password rules](#passwordrules-rules-for-new-passwords), naming the account, where (password change, recovery, registration, admin reset, new user or copy, by whom) and which rules (`banned_word`, `breached`, ...), never the password. The feature's own refusal event follows (1006, 6007, 4002, 7002, 7251) |
| 1301 | Error | A new password was refused because the `PasswordRules` settings can't be used, naming the account and where |
| 1302 | Warning | The breached-password check couldn't be done (no answer in time, the service or file couldn't be read, too many checks at once), with the reason and whether the password was allowed or refused as `WhenBreachCheckFails` says |
| 1303 | Warning | An admin chose a password that breaks the password rules after being warned (a reset, a new user or a copy), naming the admin, the account, where and the rules |
| 1304 | Information | An admin used Test the breach check in Settings, with the result |
| **1400s** | | **Bot check** (the portal's proof of work on the public forms, 1400 to 1419; the portal writes these to its own log) |
| 1400 | Information | Portal: a bot check answer was refused, naming the form, the browser's address and why (`Missing`, `Malformed`, `BadSignature`, `WrongForm`, `WrongDifficulty`, `Expired`, `WrongSolution`, `Replayed`, `ReplayListFull`, `Unavailable`). The form gives its usual failure answer |
| 1401 | Warning | Portal: the bot check remembers 100,000 recent answers, so new ones are refused until older ones expire (logged once until it has room again) |
| 1402 | Warning | Portal: the bot check can't track more addresses or usernames (50,000 per table), so anyone it doesn't know gets the highest difficulty, and sign-in asks for the check, until older entries expire |
| 1403 | Warning | Portal: the bot check settings couldn't be read from the broker, so the defaults apply, with the check on |
| 1404 | Information | Portal: the bot check signing key was created (or replaced a file that wasn't a key) |
| 1405 | Error | Portal: the bot check signing key can't be read or written, so registration, forgotten passwords and sign-in after failures refuse until it can |
| **2000s** | | **Channel to the portal** |
| 2001 | Information | Connected to the portal |
| 2002 | Warning | The portal stopped reading answers; the connection was dropped |
| 2003 | Warning | Too many requests in progress; one was refused |
| 2004 | Warning | Unexpected message from the portal, ignored |
| 2005 | Warning | Request rejected because it was expired or replayed |
| 2006 | Error | A request failed with an error, including the exception (also when a `policy.json` setting can't be read). Written with the request's actor and targets, and the object a bulk action was working on when it failed, so the activity log finds it |
| 2007 | Warning | The portal accepted the broker but it couldn't write `connected.json`, so an update waiting for it will roll back |
| **3000s** | | **Service** (3100s: the installer) |
| 3001 | Error | The settings folder could be changed by other users, so its contents were discarded. Pair again |
| 3002 | Warning | Not paired with a portal yet |
| 3003 | Error | The broker's certificate is missing from `LocalMachine\My`. Pair again |
| 3004 | Warning | Couldn't reach the portal; retrying |
| 3005 | Information | The portal closed the connection; reconnecting |
| 3006 | Error | `policy.json` couldn't be read when the service started (for example not valid JSON); every feature that reads the policy refuses until the file is fixed (saving the fixed file is enough) |
| 3050 | Information | (Portal log) At startup: the time zone the portal shows dates and times in, from the container's `TZ` (UTC when it's not set) |
| 3051 | Warning | (Portal log) At startup: `TZ` names a time zone the container doesn't have, so dates and times are shown in UTC |
| 3101 | Information | `install-broker.ps1` installed the broker, with the version and who ran it |
| 3102 | Information | `install-broker.ps1` upgraded the broker, with both versions and who ran it |
| 3103 | Warning | `install-broker.ps1` refused a `ship-broker.exe` whose SHA-256 didn't match, with both hashes |
| 3104 | Warning | `install-broker.ps1` refused a `ship-broker.exe` whose GitHub attestation didn't verify |
| 3105 | Information | `install-broker.ps1` uninstalled the broker, and whether its settings were kept |
| 3106 | Warning | `install-broker.ps1` found an install folder it can't trust (owned by or writable for someone other than SYSTEM and Administrators, or it couldn't be checked) and moved it aside, or couldn't move it and installed nothing; or a failed install left the service stopped and disabled because the folder it would run from isn't known to be trusted |
| 3110 | Information | An admin asked the broker to update itself: who, from where, and both versions |
| 3111 | Information | A release was downloaded and verified: version, SHA-256 and which release key signed it |
| 3112 | Warning | An update was refused and nothing was changed: not an admin, no recent confirm, not a newer version, a bad signature or hash, a folder that can't be trusted, too many requests, a download that failed |
| 3113 | Information | The updater started replacing the broker |
| 3114 | Information | The update succeeded and the new broker connected |
| 3115 | Error | The new broker didn't work, so the old one was put back, with why |
| 3116 | Error | The update failed and so did putting the old broker back, with what is on disk |
| 3117 | Information | The daily check found a newer signed release |
| 3118 | Warning | The updater couldn't start the service or tidy up after an update |
| 3119 | Warning | The daily update check couldn't reach GitHub; it tries again in an hour |
| **3200s** | | **Direct LDAP mode** (in the portal's container log; see [ldap.md](ldap.md)) |
| 3201 | Information | Direct LDAP mode started: the kind of directory, server, port, encryption, service account and password file |
| 3202 | Error | Direct LDAP mode can't start: its settings can't be used, or a broker is paired too |
| 3203 | Warning | The directory server's certificate was refused, with why (wrong name, untrusted chain, not from the configured CA) |
| 3204 | Warning | The directory refused a sign-in for a reason other than a wrong password (Active Directory's "data" code, such as 533 for disabled or 775 for locked out), or the bind failed with an error |
| 3205 | Warning | The directory refused a password change with an unexpected result |
| 3206 | Warning | A group in `DirectLdap:ProtectedGroups` (or the admin group) wasn't found, so every account counts as protected |
| 3207 | Warning | An admin change was refused because the account isn't in `DirectLdap:AdminOus` |
| 3208 | Error | The service account's password file can't be read (missing, empty, more than one line); never its content |
| 3209 | Information | Direct LDAP mode was turned on from the setup page, from which address |
| 3210 | Information | Direct LDAP mode was turned off in Settings, by which admin; setup is open again |
| 3211 | Warning | A connection test from the setup page failed, with why |
| 3212 | Warning | Direct LDAP: an account's groups nest deeper than 10 levels or number more than 2000, so they count as unknown: the account counts as protected, and admin, recovery-profile and sign-in group checks for it are refused |
| 3213 | Warning | Direct LDAP (OpenLDAP): `uniqueMember` values couldn't be used. Either a value that could name an account (or a group it's in) can't be read (not a DN, or a malformed unique identifier `dn#'bits'B`): that account's groups count as unknown, other accounts aren't affected. Or the read of all of them found more than 1,000,000 values or took over 2 minutes: everyone's groups count as unknown until a later read succeeds. Accounts whose groups are unknown count as protected, and group checks for them are refused |
| 3214 | Warning | Direct LDAP: an account's groups count as unknown for another reason: it has more than 20 `uid` values or a `gidNumber` that isn't a number (OpenLDAP), or, when `tokenGroups` can't be read (Active Directory, Samba), its primary group can't be told (no readable `primaryGroupID`) or found by its SID, or a group it's in (or its primary group is in) has no readable `objectSid` or a `tokenGroups` value isn't a SID; in OpenLDAP, a `posixAccount` without a readable numeric `gidNumber` or an account whose `objectClass` can't be read. The account counts as protected, and group checks for it are refused |
| 3221 | Warning | Linux broker (or another broker over LDAP): a change to an object was refused because this directory connection only changes who is in a group |
| 3222 | Warning | Linux broker (or another broker over LDAP): changing a group's members was refused because it is, or is nested in, a protected group, or that couldn't be told |
| **3300s** | | **Remote install** ("Install it for me" on the setup page). Written by the portal to its own log (`docker logs ship`), not to the DC |
| 3220 | Information | The Linux broker started: its version, the kind of directory, server, port, encryption, service account and password file ([linux-broker.md](linux-broker.md)). 3001 to 3006, 3202 and 3208 are written by it too, with the meanings above (3001: its data folder is a link or not its own, or its pairing files can't be read; 3003: the pinned certificate isn't in `identity.pfx`; 3202: the directory settings can't be used, and it exits) |
| 3301 | Information | A remote install started: the DC, the account it signs in with and the browser's address |
| 3302 | Information | The installer finished on the DC with exit code 0, and whether it ran over HTTPS or HTTP |
| 3303 | Warning | A remote install failed, with the reason (no HTTPS and HTTP not allowed, the sign-in was refused, the certificate changed, the installer's exit code, a timeout) |
| 3304 | Warning | The DC's HTTPS certificate isn't trusted by the portal, with its SHA-256; the install waits for the admin to confirm it |
| 3305 | Information | The admin confirmed the DC's HTTPS certificate, with its SHA-256 |
| 3306 | Warning | HTTPS didn't answer, so the install uses HTTP with message encryption, as the admin allowed |
| 3307 | Warning | A remote install was refused before connecting, with the reason (invalid name or account, a broker is already paired, another install is running, turned off) |
| 3308 | Information | The admin cancelled a remote install |
| 3309 | Error | A remote install failed with an unexpected error, including the exception |
| **3400s** | | **Finishing setup** (3400 to 3403 on the DC; 3410 to 3412 in the portal's own log) |
| 3400 | Information | Setup set the first admin group (`Admin:Group`): who chose it (a domain administrator in it), which group, from which address |
| 3401 | Warning | Choosing the admin group during setup was refused for an account, with the group and why (no valid session, an admin group is already set, not a domain administrator, not in the group, no such group, an old sign-in, outside `Admin:AllowedNetworks`, policy.json can't be read or changed meanwhile, direct LDAP mode) |
| 3402 | Error | Setup couldn't check whether an account is a domain administrator (or in the group), so it refused; with the exception |
| 3403 | Warning | Setup's group picker was refused for an account, with why |
| 3410 | Information | Setup opened without the setup code for a browser on the home network, with its address (`Ship__Setup__RequireCode=Auto`) |
| 3411 | Information | Setup looked for domain controllers for a browser: how many it found, the domains asked about in DNS, and the network it scanned (if any) |
| 3412 | Warning | Setup didn't look for domain controllers for a browser, with why (setup locked, a typed name that isn't a domain, asked again too soon, too many searches at once) |
| **4000s** | | **Self-registration** |
| 4001 | Information | Account created (enabled, or disabled until approved) |
| 4002 | Warning | Registration refused, with the reason (turned off, invalid fields, hourly limit, no free name) |
| 4003 | Warning | The domain rejected the password; the new account was removed |
| 4004 | Error | Creating the account failed |
| 4005 | Error | A step after creating the account failed; the account is being removed |
| 4006 | Critical | A half-created account couldn't be removed. Delete it by hand |
| 4007 | Error | Registration is enabled but its settings can't be used, with what's wrong |
| 4008 | Warning | Creating an account had no clear answer from AD, but the account existed with this attempt's `adminDescription` marker, so it was removed |
| 4010 | Warning | An account was approved, but its *Pending approval* description couldn't be removed |
| 4011 | Error | Sending an email about a new or decided account failed |
| **5000s** | | **Profile editing** |
| 5001 | Information | A user changed their own attributes |
| 5002 | Information | The broker wrote attributes with its own rights (`BrokerWritableAttributes`) |
| 5003 | Warning | A profile change was refused, with the reason |
| 5004 | Warning | A profile update named an attribute that isn't editable |
| 5005 | Warning | A photo upload was refused, with the reason |
| 5006 | Warning | Active Directory refused a profile change, with its result code |
| 5007 | Warning | A change to the recovery email or mobile number was refused because the sign-in was too long ago |
| **5100s** | | **Confirming a new recovery email** |
| 5101 | Information | A code to confirm a new recovery email was sent (My profile) |
| 5102 | Warning | No code was sent, with the reason (not editable, invalid address, no mail, hourly limit, asked less than a minute ago) |
| 5103 | Error | The mail server refused the code; the user was told and the code dropped |
| 5104 | Information | A new recovery email was confirmed with its code and saved |
| 5105 | Warning | Confirming refused, with the reason (wrong, expired or used-up code, or a code for another address) |
| 5106 | Warning | A profile update tried to save a new recovery email directly while `Profile:VerifyRecoveryEmail` is `Required` |
| 5107 | Information | The previous recovery email was told it was changed or removed |
| 5108 | Error | Sending that notice failed |
| 5110 | Warning | The previous recovery email wasn't told about a change because of the hourly notice limits |
| 5111 | Information | A code to confirm a registrant's recovery email was sent |
| 5112 | Warning | No code was sent to a registrant, with the reason (hourly limit, or the same address asked again within a minute) |
| 5113 | Error | Sending a registrant's code failed |
| 5114 | Information | A registrant confirmed their recovery email |
| 5115 | Warning | A registrant's code was refused (wrong, expired, used up, or for another address or browser session) |
| 5116 | Warning | A registrant asked for or entered a code while registration, `Registration:VerifyRecoveryEmail` or mail is off |
| **5200s** | | **Signed-in sessions and "Wasn't me" links** (5210 to 5221 are written by the portal to its own log, `docker logs ship`; 5230 to 5240, the session ticket key and the used reset token and email proof lists, by the broker, or by the portal in direct LDAP mode) |
| 5200 | Warning | An admin signed a user out of SHIP everywhere (the portal ends the sessions) |
| 5201 | Critical | Someone used a "Wasn't me" link: the account's owner says they didn't make a change. SHIP signs it out everywhere; check the account |
| 5202 | Warning | A "Wasn't me" link was refused, with the reason (damaged or not from this broker, expired, already used, links off). Never the link itself |
| 5203 | Error | The list of used links couldn't be saved; the link worked, and after a restart could work once more |
| 5204 | Warning | The list of used links couldn't be read, so every link sent until then is refused |
| 5205 | Warning | A link was refused because 10,000 used links are remembered already |
| 5206 | Warning | A security email went out without its link because the link couldn't be made (for example `secure-link-key.bin` can't be read), with the exception |
| 5207 | Warning | A "Wasn't me" link was used again within 5 minutes of its first use (its answer may not have reached the browser), so the account is signed out everywhere again |
| 5230 | Warning | A new session ticket key was made in `ticket-key.bin` because there was none (the first start of the version that keeps it, the file was deleted, or a damaged one was set aside): everyone signed in before signs in again |
| 5231 | Information | The running broker picked up a rotated session ticket key (`ship-broker sessions rotate-key`), and whether sessions signed before keep working (one rotation) or end (a second one) |
| 5232 | Error | `ticket-key.bin` can't be decrypted or isn't a key file: it was renamed to `ticket-key.bin.bad-<date>-<time>` and a new key made, so everyone signs in again |
| 5233 | Error | `ticket-key.bin` can't be opened (permissions, another program holds it), with the exception. It's left alone; a broker that has the key keeps using it, one that's starting signs nobody in until it can be read. Written once until it can |
| 5234 | Warning | Session tickets are signed with a key kept in memory only, so a restart signs everyone out, with why: `Sessions:PersistentKey` is `false` (and whether `ticket-key.bin` was removed), or `policy.json` couldn't be used when the service started |
| 5235 | Error | `reset-tokens-used.bin` or `registration-proofs-used.bin` can't be opened (permissions, another program holds it), with the exception: reset tokens or registration email proofs are refused until it can |
| 5236 | Error | A list of used reset tokens or registration email proofs can't be decrypted or isn't such a list, so it was started again: every token issued until then is refused |
| 5237 | Error | A list of used reset tokens or registration email proofs couldn't be saved, with the exception, so the token being used was refused |
| 5238 | Warning | A reset token or registration email proof was refused because 10,000 used ones are remembered already |
| 5239 | Error | A list of used reset tokens or registration email proofs is missing although tokens were issued (it was deleted), so it was started again: every token issued until then is refused |
| 5240 | Warning | A list of used reset tokens or registration email proofs was made because there was none, before a token was issued: the first one since this version, or the list was lost, and then every token issued before is refused |
| 5210 | Information | A user signed out one of their other sessions (portal) |
| 5211 | Information | A user signed out everywhere else, with how many sessions ended (portal) |
| 5212 | Information | A password change ended the account's other sessions (portal) |
| 5213 | Information | A password set without signing in (Forgot password, or a helpdesk set-password link) ended the account's sessions, with how (portal) |
| 5214 | Information | A password reset by an admin or the helpdesk ended the user's sessions (portal) |
| 5215 | Warning | An admin signed a user out everywhere, with how many sessions ended (portal) |
| 5216 | Warning | A "Wasn't me" link ended the account's sessions (portal) |
| 5217 | Warning | The portal's session list couldn't be read (or was marked out of date), so everyone signs in again (portal) |
| 5218 | Error | The portal's session list couldn't be saved (portal) |
| 5219 | Information | An older session was signed out because the account has 20 already (portal) |
| 5220 | Warning | A reset with Forgot password got no answer from the broker, so the password may be set: the account's sessions ended to be safe (portal) |
| 5221 | Critical | After sessions ended, the session list could be neither saved, marked out of date nor removed: if the portal restarts before a save works, those sessions could come back. Fix the data folder (portal) |
| **6000s** | | **Forgotten passwords** |
| 6001 | Information | Recovery code sent |
| 6002 | Warning | No code sent, with the reason (for example "protected (administrative) account", or a profile without email codes) |
| 6003 | Error | Sending the code failed (the mail server refused) |
| 6004 | Information | Code verified, with the recovery profile |
| 6005 | Warning | Code refused |
| 6006 | Information | Password reset through recovery, with how it was proven and the recovery profile |
| 6007 | Warning | Reset refused, with the reason |
| 6008 | Warning | Recovery is turned off or mail isn't configured |
| 6009 | Error | Sending the reset notice failed |
| 6010 | Error | The password was reset, but unlocking the account failed |
| 6011 | Warning | Active Directory refused the new password, with its result code |
| 6012 | Error | Looking up an account for recovery failed; it was refused like any other |
| 6013 | Information | Account unlocked through recovery without a new password, with how it was proven and the recovery profile |
| 6014 | Warning | Unlock through recovery refused, with the reason |
| **6100s** | | **Security questions and recovery profiles** |
| 6101 | Information | Security answers accepted during recovery, with the profile and the stored format (PWM or SHIP) |
| 6102 | Warning | Security answers refused, with the reason (wrong answers, decoys for an unknown or ineligible account, paused, code needed first) |
| 6103 | Warning | Answers for an account are paused after too many wrong ones; the recovery email is told |
| 6104 | Information | A user saved their security questions |
| 6105 | Warning | Saving security questions refused, with the reason (old sign-in, a broken rule, the store refused) |
| 6106 | Information | The user can't write the answers attribute, so the broker wrote it on their own entry |
| 6107 | Warning | A group a recovery profile names wasn't found, so recovery is refused for the accounts that profile (or an earlier one) would decide on |
| 6108 | Error | A user's stored answers couldn't be read (damaged, or a format SHIP doesn't know) |
| 6109 | Error | Sending the notice about wrong answers failed |
| 6110 | Information | Security questions were shown during recovery: the account's own, or decoys and why |
| 6111 | Warning | An admin couldn't clear a user's answers because the store refused |
| 6112 | Error | The admin console couldn't read whether a user has answers |
| 6113 | Warning | Active Directory refused writing the answers attribute, with its result code |
| 6114 | Information | An admin used Check a user in Settings to see which recovery profile applies to an account |
| 6115 | Error | Looking up the groups the recovery profiles name failed; recovery was refused like any other |
| 6116 | Error | Reading or using an account's security answers during recovery failed (the store or the answer key); they were treated as not set up |
| 6117 | Error | The answer key couldn't be read, so recovery showed questions picked without it, for every account alike |
| 6300 | Information | Username reminder sent to an account's recovery email |
| 6301 | Warning | No username reminder sent, with the reason (no account, more than one, ineligible accounts and why, throttled) |
| 6302 | Error | Sending the username reminder failed |
| 6303 | Error | Looking up accounts by recovery email failed; it was answered like any other |
| 6304 | Warning | Username reminders are turned off or mail isn't configured |
| 6310 | Information | An admin sent a test of one email from Settings, Emails |
| 6311 | Warning | A test of one email was refused or failed, with the reason |
| 6312 | Warning | SHIP's own wording of an email was sent: its saved wording couldn't be used, or the whole Emails section can't be (logged once per refusal, not with every email; events 3006 and 8007 say why) |
| 6118 | Warning | The forest's UPN suffixes couldn't be read, so names are matched with the AD DNS domain and the registration suffix only for now |
| **6200s** | | **Notifications** (6200 to 6249) |
| 6200 | Information | A security notice was sent to an account's owner, with what it was about (never the address) |
| 6201 | Warning | A security notice wasn't sent, with the reason (mail isn't set up, no address, the account wasn't found, the hourly limit, turned off meanwhile) |
| 6202 | Error | Sending a security notice failed 3 times, so it was dropped, including the last exception |
| 6203 | Warning | A security notice was dropped because 1,000 were already waiting |
| 6204 | Warning | No security notice was queued because the `Notifications` section can't be used |
| 6205 | Error | Looking up the account for a security notice failed, so it wasn't sent |
| 6206 | Error | The notifications background work failed (sending a notice, or checking whether reminders are due), including the exception; it carries on |
| 6207 | Information | An account was locked out and a security notice was queued for its owner |
| 6210 | Information | A run of password expiry reminders started (daily, or from Settings), with how many it will send |
| 6211 | Information | A run finished: how many were sent, sent to only some of their addresses, failed, skipped because the password expired meanwhile, already reminded, without an address, left for the next run, and accounts read |
| 6212 | Warning | A run was refused, with the reason (turned off, mail isn't set up, the section can't be used, a group in `ReminderGroups` wasn't found, a run is already going) |
| 6213 | Error | `reminders.json` can't be read, so no reminders go out until it's fixed or deleted |
| 6214 | Error | A reminder to an account failed 3 times; it's tried again on the next run |
| 6215 | Warning | A run read the most accounts it reads (50,000) and stopped; narrow `ReminderOus` |
| 6216 | Error | A run failed (for example an OU in `ReminderOus` doesn't exist), including the exception |
| 6217 | Information | An admin previewed reminders in Settings |
| 6218 | Error | A run stopped after several reminders in a row failed (is mail working?) |
| 6219 | Error | `reminders.json` couldn't be saved, so nothing more goes out until it is (the broker keeps the record in memory and tries again on the next run) rather than risk sending reminders twice |
| 6220 | Information | An admin chose Send reminders now in Settings, with whether it started or why not |
| 6221 | Warning | With `SendTo = Both`, a reminder reached only some of an account's addresses; the others failed 3 times and are tried again on the next run |
| 6222 | Warning | A reminder run found wording saved in the obsolete `Notifications` reminder settings (`ReminderSubject`, `ReminderText`, `ReminderHtml`), which is no longer used: reminders are worded in Settings, Emails |
| **6400s** | | **Push channels** (6400 to 6429; never the destination, the token or the code) |
| 6400 | Information | A code to confirm a new push destination was sent, with the channel |
| 6401 | Warning | A code to confirm a new push destination was refused, with the reason (channel off or not set up, an old sign-in, a destination of the wrong shape, too soon, the hourly limit) |
| 6402 | Error | Sending the code to confirm a new push destination failed, with a safe reason (the service's status, no answer, an address SHIP doesn't send to) |
| 6403 | Information | A user confirmed a push destination with its code, and it was saved |
| 6404 | Warning | Confirming a push destination was refused, with the reason (wrong or expired code, a code for another destination, an old sign-in, the store didn't take it) |
| 6405 | Information | A user removed their push destination |
| 6406 | Error | A user's push destination can't be used (the store or the key failed, or the value isn't one SHIP sealed for that account), so it counts as none |
| 6407 | Error | Saving a push destination failed, including the exception |
| 6410 | Information | A recovery code was sent to an account's push channel |
| 6411 | Warning | No recovery code was sent to a push channel, with the reason (no account, ineligible and why, the profile doesn't use push codes, no usable channel, throttled, too soon) |
| 6412 | Error | Sending a recovery code to a push channel failed, with a safe reason |
| 6413 | Information | A recovery code from a push channel was verified |
| 6414 | Warning | A recovery code from a push channel was refused, with the reason |
| 6420 | Information | A security notice (or the notice after a reset) went to an account's push channel |
| 6421 | Warning | A notice to a push channel wasn't sent, with the reason (the hourly limit, the service refused it) |
| 6422 | Warning | A push channel's token wasn't sent: it was saved for a different server. Enter it again in Settings, Push channels |
| 6423 | Warning | A push message didn't go out after its tries, with a safe reason |
| 6424 | Error | A push channel's token file can't be read (damaged, permissions, DPAPI), with the exception's type only, so nothing was sent through it. Enter the token again in Settings, Push channels |
| **7000s** | | **Directory admin console** |
| 7001 | Information | An admin's change succeeded (including clearing security questions) |
| 7002 | Warning | An admin's change was refused, with the reason (for example krbtgt, a protected account, an old sign-in, or Active Directory said no) |
| 7003 | Warning | Someone who isn't an admin (or with the console off) tried to use the console |
| 7004 | Warning | A password reset only partly applied (must change or unlock failed) |
| 7005 | Warning | Active Directory refused an admin's change, with its result code |
| 7006 | Warning | The admin group from `policy.json` wasn't found |
| 7020 | Warning | An admin offboarded or locked down an account, with how many steps were done |
| 7021 | Warning | Offboarding, locking down or adding groups back was refused, with the reason |
| 7022 | Warning | An admin made an invite link, with when it stops working |
| 7023 | Warning | Making an invite link was refused, with the reason |
| 7024 | Error | An offboarding step failed, with the exception; the other steps went on |
| 7025 | Information | An admin cancelled a user's set-password link |
| 7026 | Information | A user set their password with an admin's invite link |
| 7027 | Error | `invites.json` couldn't be read or written, with the exception |
| 7101 | Information | An admin's change to a group, computer, attributes or a user's Account or Organization tab succeeded: the action (members added or removed with their names, enable or disable, the attribute names changed, the account options turned on or off) and the object, never attribute values |
| 7102 | Warning | Such a change was refused, with the reason (critical object, protected account, old sign-in, a value that doesn't fit, an attribute SHIP doesn't edit, changed meanwhile, or Active Directory said no) |
| 7103 | Warning | Active Directory refused a change to an object, with the attributes, its result code and message |
| 7104 | Warning | A request for groups, computers, OUs, the tree, the attribute editor, creating objects, copying, renaming, moving or deleting objects, or the AD Recycle Bin was refused because this directory connection doesn't offer them (direct LDAP mode), naming the admin |
| **7200s** | | **Copy, rename, move and delete** |
| 7201 | Information | An admin copied a user, renamed, moved or deleted an object, or cleared its protection from accidental deletion: the action and the object's name, objectGUID and DN (for a copy, the new user and the original), never values or passwords |
| 7202 | Warning | Such an action was refused, with the reason (critical object, protected account, old sign-in, a name in use, protected from accidental deletion, not empty, objects inside hidden from the admin, outside the domain partition, the typed name or count didn't match, too many objects, or Active Directory said no) |
| 7203 | Warning | Active Directory refused renaming, moving or deleting an object, or clearing its protection, with its result code and message |
| 7204 | Warning | A rename only partly applied: the other names changed but the DN didn't |
| **7250s** | | **Creating objects** |
| 7250 | Information | An admin created a user, group, OU, contact or computer: its name, objectGUID and container, the template it came from, and whether it's disabled or protected from accidental deletion. Groups it joined are 7101 events |
| 7251 | Warning | Creating an object was refused, with the reason (invalid fields, a name in use, the container, the template, an old sign-in for a new user, or Active Directory said no). A member or group to join that's refused (critical, protected, old sign-in, the wrong kind of object) is a 7102 event, as in the Members tab |
| 7252 | Warning | Active Directory (or, for the Linux broker, the directory over LDAP) refused creating an object or a step after it (password, flags, protection, removing it again), with its result code and message |
| 7253 | Warning | The domain refused a new user's password; the user was removed again |
| 7254 | Error | A step after creating an object failed (its password or flags, or protection); it's being removed |
| 7255 | Critical | An object was created but couldn't be finished or removed. Delete it by hand |
| 7256 | Warning | An object template can't be used (its OU or a group doesn't resolve, a value doesn't fit the schema, the suffix isn't the forest's), with what's wrong |
| 7257 | Error | Creating an object got no clear answer from the directory; it may or may not exist, so it was left for the admin to check |
| 7258 | Warning | A new OU is protected from accidental deletion, but Everyone couldn't be denied deleting children of its parent, with why; the admin is told |
| 7259 | Warning | An object was created, but reading it back for the answer failed, with the exception; the answer describes it from the request |
| 7260 | Error | An object was created, but adding it to a group failed with an error, with the exception; that group is reported as not joined and the rest go on |
| **7300s** | | **LAPS and BitLocker** |
| 7300 | Information | An admin was shown a computer's LAPS password: the admin, the computer and which kind (Windows LAPS, encrypted or not, or legacy LAPS). Never the password |
| 7301 | Information | An admin was shown a BitLocker recovery password: the admin, the computer and the key ID. Never the recovery password |
| 7302 | Information | An admin expired a computer's LAPS password (Windows LAPS, legacy LAPS or both), on its LAPS tab or with a bulk action |
| 7303 | Warning | Showing a LAPS password or BitLocker key, or expiring the LAPS password, was refused, with the reason (turned off in the policy, old sign-in, a domain controller or other critical object, a protected computer, not a computer, nothing stored or not readable, encrypted and not decrypted, a key not under that computer, not managed by LAPS, or Active Directory said no) |
| 7304 | Warning | Windows didn't decrypt an encrypted LAPS password for the admin, with its error code (not an authorized decryptor, or the domain's key couldn't be reached) |
| 7305 | Error | A stored LAPS password or BitLocker recovery password isn't in the format Windows writes, so it wasn't shown |
| 7306 | Information | An admin searched BitLocker recovery keys by key ID, with the ID typed and how many were found |
| **7350s** | | **Saved queries and bulk actions** |
| 7350 | Information | An admin ran a query, with how many objects it found (and whether it stopped at `Queries:MaxResults`); written for the first page only |
| 7351 | Information | An admin downloaded a query's results as CSV, with how many rows |
| 7352 | Warning | A query request was refused, with the reason (queries turned off, unknown query, a parameter or value that doesn't fit, an attribute the policy hides, a group that doesn't exist) |
| 7353 | Information | An admin saved a query, personal or shared |
| 7354 | Information | An admin deleted a saved query |
| 7355 | Error | `queries.json` couldn't be read or written, including the exception; nothing was saved over it |
| 7360 | Information | An admin previewed a bulk action, with its plan and how many objects would change, are already that way and would be skipped |
| 7361 | Information | A bulk action changed an object: the action (attribute names, never values), the object and the plan |
| 7362 | Warning | A bulk action skipped an object when applying it, with why (for example it became protected after the preview) |
| 7363 | Warning | A bulk action failed on an object, with why (Active Directory denied access, it changed meanwhile, the value was refused) |
| 7364 | Information | A bulk plan ended (applied, stopped, replaced by a newer preview, expired, or still open when the broker stopped), with how many objects changed, were already that way, were skipped, failed and weren't applied |
| 7365 | Warning | A bulk request was refused as a whole, with the reason (bulk actions off, no recent sign-in, too many objects, the plan expired, the group or OU can't be used, an attribute that isn't allowed) |
| 7366 | Error | A bulk action failed on an object with an error, including the exception; the other objects went on |
| **7400s** | | **A user's Account and Organization tabs, and the reset dialog (7400 to 7449)** |
| 7401 | Warning | An admin made an account easier to attack: turned on reversible encryption or "Do not require Kerberos preauthentication", or turned off "Smart card is required", "Account is sensitive and cannot be delegated" or Kerberos AES support. The change itself is in 7101 |
| 7402 | Warning | Account settings only partly applied: some of the attributes and "User cannot change password" (the account's permissions) changed and the rest didn't, with which |
| 7403 | Information | A user was told at their recovery email that an admin reset their password (never the password) |
| 7404 | Error | Sending that notice failed |
| 7405 | Warning | That notice wasn't sent, with the reason (mail isn't set up, no recovery email, hourly notice limits); the reset still happened |
| 7406 | Warning | The recovery email for that notice couldn't be looked up |
| 7407 | Warning | The fine-grained password policy of a user couldn't be read for the reset dialog, so it showed the domain's rules |
| 7408 | Warning | Changing "User cannot change password" in a user's permissions failed: Active Directory refused it (with its result code and message), or SHIP couldn't read the permissions it returned |
| **7450s** | | **The AD Recycle Bin** |
| 7450 | Information | An admin restored a deleted object from the AD Recycle Bin: its name, objectGUID and DN, where it went (and its new name, if it got one) and whether the account is enabled (left out when it can't be read back; the restore still counts as done); an OU restored first, before an object that was in it, is recorded on its own |
| 7451 | Warning | Listing deleted objects or restoring one was refused, with the reason (the Recycle Bin off or unknown, restoring turned off, Deleted Objects hidden from the admin, recycled, a critical object, a protected one with the policy off or an old sign-in, a username or sign-in name in use, where it was gone or deleted too, a destination SHIP doesn't use, or Active Directory said no) |
| 7452 | Warning | Active Directory refused restoring an object, with its result code and message |
| 7453 | Warning | A restore only partly applied: OUs it was in were restored, then a later one (or the object itself) wasn't |
| **7480s** | | **Fine-grained password policies (7480 to 7499)** |
| 7480 | Information | An admin created a fine-grained password policy (PSO), with its precedence |
| 7481 | Information | An admin changed a PSO, naming the settings that changed (never values) |
| 7482 | Information | An admin deleted a PSO |
| 7483 | Information | An admin applied a PSO to users or groups, or stopped applying it, naming them |
| 7484 | Warning | A PSO change was refused, with the reason (changes turned off, no recent sign-in, settings that break Active Directory's rules, a name in use, not a user or global security group, a protected account while they're turned off, one that would make the admin's own password expire at once while they can't change it, protected from accidental deletion, Active Directory denied access, changed meanwhile) |
| 7485 | Warning | A PSO change made passwords easier to attack: reversible encryption on, complexity off, a shorter minimum length or history, lockout off or later, passwords expiring later or never. The change itself is in 7480 or 7481 |
| 7486 | Warning | The fine-grained password policy of someone changing their password couldn't be read, so the checklist showed the domain's rules (with the exception, if any) |
| **7500 to 7529** | | **History tab and Activity page** |
| 7500 | Information | An admin looked at SHIP activity: the filters (time range, part of SHIP, outcome, who, words, the object) and how many events were shown |
| 7501 | Information | An admin downloaded SHIP activity as CSV: the filters and how many events |
| 7502 | Information | An admin looked at an object's attribute history (the object's name and objectGUID) |
| 7503 | Warning | Looking at attribute history or SHIP activity was refused, with the reason (turned off, direct LDAP mode, filters that can't be used, no such object, the log busy with other searches) |
| 7504 | Error | The broker couldn't read its own event log for the Activity page (or the Reports page's usage report), including the exception |
| 7505 | Warning | Replication metadata values of an object weren't in the format Active Directory writes, so they were left out of its history, with how many |
| 7506 | Error | Linux broker and direct LDAP: the activity log file has an entry that was changed, removed or moved, with where |
| 7507 | Error | Linux broker and direct LDAP: an event couldn't be written to the activity log, with why (at most once an hour) |
| 7508 | Information | Linux broker and direct LDAP, at start: the records the activity log holds and the newest one's hash, to compare later |
| 7509 | Error | Linux broker and direct LDAP: the activity log can't be read, so it couldn't be checked |
| 7510 | Warning | Linux broker and direct LDAP: a line of the activity log was never finished (a crash or a full disk), with where. The entries around it still check out |
| **7530s** | | **Permissions and Delegate control** |
| 7530 | Information | An admin delegated control of an OU: the OU, who got permissions, and each entry added (who, the rights, which objects it applies to), or that every entry was already there |
| 7531 | Warning | Reading permissions, an effective access estimate, Delegate control or removing delegated permissions was refused, with the reason (can't read the permissions, not an OU SHIP changes, something critical inside, an entry for the admin, the admin group or a group in it, a trustee SHIP never gives permissions to, turned off in the policy, a task the schema can't support, a secret attribute, too many entries, warnings not confirmed, a plan or permissions that changed meanwhile, an entry SHIP doesn't remove, old sign-in) |
| 7532 | Information | An admin removed delegated permissions from an OU, with each entry removed |
| 7533 | Warning | Active Directory refused writing an OU's permissions for Delegate control or a removal (with its result code and message), or SHIP couldn't read the permissions it read back |
| 7534 | Warning | An admin confirmed warnings and gave risky permissions on an OU (to a group that holds everyone, full control, changing permissions, DCSync rights, LAPS or BitLocker secrets), with the warnings |
| 7535 | Information | An admin estimated the effective access of a user, group or computer on an object |
| 7536 | Warning | A delegation or a removal was written, but reading the OU's permissions back showed something else (Active Directory changed an entry, or someone wrote at the same moment); recorded as made, not retried |
| **7560 to 7599** | | **Helpdesk** |
| 7560 | Information | A helpdesk user did something for a caller (reset a password, sent a set-password link, unlocked, cleared security questions, reset an authenticator app), with how the caller was checked |
| 7561 | Warning | A helpdesk action was refused, with the reason (not allowed, outside the helpdesk's OUs, protected, caller not checked, no recent sign-in, hourly limit, Active Directory denied it) |
| 7562 | Warning | Someone was refused the helpdesk: it's off, not allowed in direct LDAP mode, or they aren't in a helpdesk group |
| 7563 | Information | A helpdesk user checked a caller, with the method (a code by email, the authenticator app or the security questions) |
| 7564 | Warning | Checking a caller failed or was refused, with the method and the reason (wrong code or answers, not set up, paused, hourly limit) |
| 7565 | Information | A code to check a caller was sent to the user's recovery email |
| 7566 | Error | Sending that code failed; the code was dropped |
| 7567 | Information | A set-password link was sent to the user's recovery email, with when it stops working |
| 7568 | Error | Sending that link failed; the link was ended |
| 7569 | Information | A user set their password with a set-password link, as the helpdesk user who sent it |
| 7570 | Warning | A set-password link was checked but doesn't work (unknown, expired, used, or links turned off) |
| 7571 | Warning | A helpdesk password reset only partly applied: the password was set, "must change" or the unlock wasn't |
| 7572 | Information | A helpdesk user opened someone's card |
| 7573 | Warning | Clearing a user's security answers for the helpdesk failed: the store refused it |
| 7574 | Error | Whether an account is protected couldn't be read, so the helpdesk may not change it |
| 7575 | Error | Whether a user has security answers or an authenticator app couldn't be read for their card, so it can't be used to check the caller |
| 7576 | Error | A user's security answers couldn't be read to check a caller |
| 7577 | Warning | Resetting a user's authenticator app for the helpdesk failed: the store refused it |
| 7578 | Warning | Setting a password with a set-password link was refused, with the reason (the link doesn't work, the helpdesk user who sent it left the helpdesk, the account is protected or out of scope now, the password breaks a rule) |
| 7579 | Warning | A helpdesk OU wasn't searched: it isn't in the domain, doesn't exist or can't be read |
| 7580 | Warning | The fine-grained password policy of a user the helpdesk is resetting couldn't be read, so the generated password and the checklist followed the domain's rules |
| 7581 | Warning | The password rules for a set-password link's account couldn't be read for the set-password page's checklist: its fine-grained password policy (the page shows the domain's rules), or the rules at all, for example while the `PasswordRules` section can't be used (the page asks again) |
| 7582 | Information | A helpdesk user showed a set-password link on their screen, with when it stops working |
| **7600 to 7619** | | **Where admins may work from, and changes to their own account** |
| 7600 | Warning | An admin's request to the console or Settings, or a helpdesk user's request to the helpdesk, was refused under `Admin:AllowedNetworks`, with the account, the address, the operation and why (outside the ranges, an address the portal couldn't vouch for, or a portal with no explicit `TrustedProxyNetworks`) |
| 7601 | Warning | Settings refused an `Admin:AllowedNetworks` list, with why: it leaves out the address of the admin saving it, the portal couldn't vouch for that address, or the portal has no explicit `TrustedProxyNetworks` |
| 7602 | Warning | An admin changed their own account in a user's Account, Organization or All attributes tab (`Admin:AllowSelfChanges`): the action (names of what changed, never values) and any lockout risks they confirmed (expiry in the past, logon hours, "Log on to", smart card required) |
| 7603 | Warning | (Portal log) Requests with X-Forwarded-For arrive from an address that isn't in an explicit `Ship__Hosting__TrustedProxyNetworks`, so the admin console can't use what they forward; written once per address, to find the proxy's address |
| 7604 | Warning | The objectGUID of an admin couldn't be read, so SHIP tells their own account apart by SID only, and treats an account whose SID it can't read as theirs (its lockout guards apply) |
| **7620 to 7639** | | **A user's sign-ins across domain controllers and where lockouts come from** |
| 7620 | Information | An admin searched where a user's failed sign-ins and lockouts come from: the user (username and objectGUID), the hours, the domain controllers read, and how many events and sources were found (and whether it was cut short); never the events themselves |
| 7621 | Warning | Reading a user's sign-ins or searching their lockouts was refused, with the reason (turned off, the domain controllers or the PDC emulator couldn't be found, the admin isn't in Event Log Readers or Administrators or SHIP can't tell, every Security log refused, too many searches at once, no such user) |
| 7622 | Warning | A domain controller's Security log couldn't be read, or only partly (access denied, unreachable, timed out, cut short at the most events), during a lockout search |
| 7623 | Debug | An admin read a user's sign-ins on the domain controllers, with how many didn't answer. Not written to the Application log |
| 7624 | Warning | A domain controller didn't give a user's sign-ins (unreachable, timed out), with the reason |
| **7640 to 7659** | | **Stale accounts, scheduled cleanup and the Reports page** |
| 7640 | Information | An admin listed stale accounts: the rules, how many were found, excluded, and left out because another DC saw a recent sign-in |
| 7641 | Warning | The stale accounts page or a cleanup report was refused for an admin, with the reason (an excluded group they can't find, a hidden attribute the rules need, no such report) |
| 7642 | Information | A scheduled stale account cleanup started (scheduled, or Run now in Settings), with what it does and how many stale accounts it found |
| 7643 | Information | A scheduled cleanup finished: found, warned, changed, left alone, failed, left for the next run, excluded, and the report's ID |
| 7644 | Warning | A scheduled cleanup was refused, with the reason (the section can't be used, a group or OU wasn't found, no OUs to act in, the admin group can't be read, direct LDAP mode) |
| 7645 | Error | A scheduled cleanup failed with an error, including the exception |
| 7646 | Information | A scheduled cleanup disabled an account with the broker's rights, with why it was stale |
| 7647 | Information | A scheduled cleanup moved an account with the broker's rights, with where to and why |
| 7648 | Warning | A scheduled cleanup left an account alone, with why (protected, outside its OUs, sign-in not confirmed on every DC, couldn't be warned, changed meanwhile) |
| 7649 | Error | Active Directory refused a scheduled cleanup's change to an account, with the result |
| 7650 | Information | A scheduled cleanup warned an account's owner that it will be disabled or moved, with the day |
| 7651 | Error | A scheduled cleanup's warning email couldn't be sent, so the account was left alone |
| 7652 | Error | `cleanup.json` (who was warned, and the reports) can't be read, so runs stop and reports can't be shown until it's fixed or removed |
| 7653 | Error | `cleanup.json` couldn't be saved |
| 7654 | Error | The email with a cleanup report's link couldn't be sent to an address in `Cleanup:ReportTo` |
| 7655 | Information | An admin pressed Run now for stale account cleanup in Settings, with whether it started |
| 7656 | Information | An admin opened a cleanup report, with how many accounts were shown and how many they can't see were left out |
| 7657 | Information | An admin looked at a report on the Reports page (enrollment or usage), with its scope |
| 7658 | Warning | Something a stale accounts list or report uses couldn't be read, so it shows less: the DCs (sign-ins stay approximate), whether the AD Recycle Bin is on (deleting isn't offered), a user's methods (counted as not set up) |
| 7659 | Warning | A report on the Reports page was refused, with the reason (reports off, the activity log off or not available, a scope the admin can't see) |
| **7700 to 7719** | | **Admin alerts** |
| 7700 | Warning | An admin alert, with what happened |
| 7701 | Warning | An admin alert didn't reach someone or the webhook, with why |
| 7702 | Error | A check for admin alerts failed, with the exception; the other checks went on |
| 7703 | Warning | A privileged group has too many members to compare |
| 7660 | Information | Family accounts: a parent (or an admin from the Family page) changed a kid: set their password, paused or unpaused them, granted or ended more time, set their sign-in hours or parents, with the details (never the password) |
| 7661 | Warning | Family accounts: a request was refused, with the reason (family accounts or parents turned off, direct LDAP mode, not their kid, outside the kids' OUs, protected, an admin or on the helpdesk, a refused password, no recent sign-in, Active Directory denied it) |
| 7662 | Error | `family.json` (schedules, extensions to take back, pauses and bedtime) can't be read, so family changes and the scheduler stop until it's fixed or removed |
| 7663 | Error | `family.json` couldn't be saved, so the change wasn't made |
| 7664 | Error | A family change failed in the directory call, so what SHIP remembers was put back |
| 7665 | Information | The family scheduler wrote a kid's sign-in hours again (an extension ended, or the week or daylight saving time changed them), naming who it acted as |
| 7666 | Error | Whether a kid is protected couldn't be read (group membership), so nobody may change them through family accounts |
| 7667 | Warning | A kid's sign-in hours were changed outside SHIP, so the scheduler leaves them alone until an admin applies them again |
| 7668 | Information | Bedtime disabled a kid's account with the broker's rights (their hours ended) |
| 7669 | Information | Bedtime enabled a kid's account again with the broker's rights (their hours started) |
| 7670 | Warning | Bedtime left a kid alone, with why (outside the kids' OUs, protected, an admin or on the helpdesk, membership unreadable) |
| 7671 | Warning | The family scheduler couldn't do something for a kid (write their hours as the person who set them, or bedtime), with why; it tries again in 15 minutes |
| 7672 | Error | The family scheduler's check failed with an error, including the exception |
| 7673 | Information | A kid SHIP remembered doesn't exist anymore (or the objectGUID is another account now), so SHIP forgot it |
| 7674 | Error | A family change was refused because `family.json` would remember more than 500 kids |
| 7680 | Information | An admin exported objects as CSV or LDIF: how many, from which list or query, the format and the attribute names (never a value), and whether it stopped at `ImportExport:MaxExportRows` |
| 7681 | Warning | An import or export request was refused as a whole, with the reason (turned off, no recent sign-in, an attribute that's a secret, hidden, read-only or not allowed, a kind of object that isn't allowed, too many rows, a template or container that can't be used, the plan expired) |
| 7682 | Information | An admin previewed an import: what it does, its plan, and how many rows would be applied, are already that way and would be skipped |
| 7683 | Information | An import row was applied (done, partly done, or already that way), with its line, the object and the plan. The console's own events (7101, 7102, 7250) record each change it made |
| 7684 | Warning | An import row was skipped or failed when applying it, with why (it changed since the preview, a password that isn't the one the preview checked, Active Directory refused it) |
| 7685 | Information | An import plan ended (applied, stopped, replaced by a newer preview, expired, or still open when the broker stopped), with how many rows were done, already that way, skipped, failed and not applied |
| 7687 | Error | An import step failed with an error, including the exception; the other rows went on |
| **7800s** | | **Passkeys** |
| 7800 | Information | A user added a passkey: its name, and whether it can be synced to other devices |
| 7801 | Information | A user removed a passkey, with its name |
| 7802 | Warning | Adding or removing a passkey was refused, with the reason (turned off, sign in again, the answer didn't check out, too many) |
| 7803 | Error | A passkey change for a user failed, with why: their own passkeys couldn't be read or saved, or another account's couldn't be read (then see 7811), including the exception |
| 7804 | Information | An admin removed a user's passkeys, with how many (-1 for a file that couldn't be read). The console's own event (7001) records the action as well |
| 7805 | Information | The helpdesk removed a user's passkeys, with how many (-1 for a file that couldn't be read). The helpdesk's own event records the action and how the caller was checked |
| 7806 | Information | A sign-in was finished with a passkey instead of the authenticator code: its name and `amr` key value |
| 7807 | Warning | A sign-in with a passkey was refused, with the reason (the answer didn't check out, its counter went backwards, the request was already used, paused after too many wrong tries) |
| 7808 | Warning | A passkey was asked for at sign-in, but the account has none that may be used now |
| 7809 | Warning | Second steps (codes and passkeys) for an account are paused after too many wrong ones, from a wrong passkey |
| 7810 | Warning | A sign-in with a passkey worked, but its counter and last use couldn't be saved |
| 7811 | Error | An account's stored passkeys can't be read or decrypted, so no one can add a passkey until they are: names that account's objectGUID and its file. Resetting its passkeys (Admin console or helpdesk) puts it right |
| 7900 | Information | A backup was written, with the file, its size, the public key's fingerprint and whether it was scheduled |
| 7901 | Error | A backup failed, including the exception |
| 7902 | Warning | An old backup couldn't be deleted |
| 7904 | Error | A backup wasn't written because its folder doesn't exist or is a system folder |
| 7903 | Warning | Another process holds the data folder's running lock: a second broker or a restore |
| **8000s** | | **Settings (policy changes)** |
| 8001 | Information | An admin changed settings in Settings: the section, and each changed setting with its new value (write-only settings only as changed or cleared) |
| 8002 | Warning | A settings change was refused, with the reason (not valid, changed meanwhile, sign-in too old) |
| 8003 | Error | `policy.json` changed but can't be used, so the last good settings stay in effect, with what's wrong |
| 8004 | Information | `policy.json` was changed outside Settings, and the new settings apply now |
| 8005 | Information | An admin sent a test email from Settings |
| 8006 | Warning | A test email failed, with the mail server's error |
| 8007 | Error | At startup, settings in `policy.json` can't be read or break their rules; requests that need them may fail |
| 8008 | Warning | The SMTP password wasn't sent because the Mail settings now name a different server or username than it was saved for. Enter it again |
| 8009 | Error | Settings were saved, but a feature's own audit event for the change (such as 8410) couldn't be written |
| 8010 | Information | At startup after an update, "Everything works inside the portal" was turned on for a Dock host an admin had paired with the console and the account and password pages: the host, the admin who paired it, and how to turn it off (once per host) |
| 8011 | Warning | `policy.json` couldn't be written for that upgrade, so nothing changed; the next start tries again |
| 8012 | Information | An admin downloaded SHIP's settings as a file (Settings > Export and import) |
| 8013 | Information | An import kept stronger "Confirm it's you" choices that were already set, instead of the file's |
| 8020 | Information | (Portal) An admin changed the site's look in Settings › General: which of the site name, tagline, accent color and home portal link changed, and the home portal link's origin now (never its path or query, which can hold a share token) |
| 8021 | Information | (Portal) An admin paired a Dock host on SHIP's pairing page: its origin and name, the approved capabilities and surfaces, what its search covers, whether the console is allowed, whether the account and password pages are, and whether everything works inside it |
| 8022 | Information | (Portal) An admin unpaired a Dock host in Settings, Docking |
| 8023 | Information | (Portal) Someone declined a Dock host's pairing request |
| 8024 | Warning | (Portal) Pairing a Dock host was refused (not an admin, sign-in too old, Settings refused it), with the reason |
| 8025 | Warning | (Portal) The paired Dock hosts couldn't be read from the broker; the last list read stays in use for at most five minutes |
| 8026 | Information | (Portal) An admin allowed a Dock host the account and password pages in Settings, Docking |
| 8027 | Information | (Portal) An admin stopped a Dock host showing the account and password pages in Settings, Docking (or unpaired it there while it had them) |
| 8028 | Information | (Portal) A sensitive change was made inside a home portal's frame: what, by whom, and the host's origin when known |
| 8031 | Information | (Portal) An admin turned on "Always open SHIP inside" a Dock host, or changed its SHIP tab (pairing or Settings), with the host and tab |
| 8032 | Information | (Portal) An admin turned off "Always open SHIP inside" a Dock host (or unpaired it, or moved it to another host) |
| 8033 | Information | (Portal) An admin turned on "Everything works inside the portal" for a Dock host in Settings, Docking |
| 8034 | Information | (Portal) An admin turned it off |
| 8035 | Information | (Portal) An admin turned on "Show the security phrase inside the portal" for a Dock host in Settings, Docking |
| 8036 | Information | (Portal) An admin turned it off |
| 8040 | Warning | A Dock status read couldn't read something for an account (its recovery and authenticator status); that part is left out of the answer |
| 8050 | Information | (Portal) SHIP's mode changed (Home and homelab or Company AD, and for Home whether the directory is an existing one or the built-in one, and whether that one is a full domain controller): who changed it, from setup or Settings, and the choice before and after |
| **8100s** | | **Importing settings from PWM** |
| 8060 | Information | The broker recorded which OU or group holds the app accounts in `policy.json` |
| 8061 | Warning | The app accounts OU or group was created but couldn't be recorded |
| 8101 | Information | An admin uploaded a PWM configuration in Settings (Import from PWM): how many SHIP settings it can set and how many PWM settings it can't import. Nothing is saved until the admin imports (event 8001) |
| 8102 | Warning | A PWM import was refused, with the reason (not a PWM configuration, a DTD, sign-in too old) |
| **8200s** | | **App tiles** (8200 to 8219; 8210 to 8219 are written by the portal to its own log, `docker logs ship`) |
| 8200 | Warning | A user's app tiles weren't shown because the `AppTiles` section can't be used (event 3006 or 8007 says why); Home carries on without them |
| 8201 | Warning | A group membership for a tile's `Groups` couldn't be checked, so that group's tiles were hidden from the user |
| 8202 | Warning | After a password change, the apps that use the same password couldn't be worked out in time (3 seconds) or at all, so none were listed. The change itself went through |
| 8210 | Information | An admin uploaded an app tile icon in Settings, with its stored name (portal) |
| 8211 | Warning | An app tile icon upload was refused, with the reason (not an admin, sign-in too old, not an image, too large, the icon limit) (portal) |
| 8212 | Information | An admin fetched a site's own icon for an app tile, with the site's host name and the stored name (portal) |
| 8213 | Warning | Fetching a site's icon failed or was refused, with the host name and the reason (an address SHIP doesn't fetch from, too large, too slow, no icon) (portal) |
| **8300s** | | **Audit forwarding to syslog (8310 and up: the portal's metrics, in the portal's log)** |
| 8300 | Information | Audit forwarding connected to the syslog server in `AuditForwarding` (first time, or after the settings changed), with the server and protocol |
| 8301 | Warning | Audit forwarding couldn't reach the syslog server, with why (no answer, refused, name not found, certificate not accepted). Events wait in the queue; said again every 10 minutes while it lasts |
| 8302 | Warning | Audit forwarding dropped events because its queue was full, with how many (and the total since the broker started). At most once a minute |
| 8303 | Information | The syslog server answers again, with how many events are still waiting |
| 8304 | Information | An admin sent a test event to the syslog server from Settings |
| 8305 | Warning | A test event failed, with why |
| 8306 | | The ID the test event carries in syslog. It isn't written to the event log |
| 8310 | Information | (Portal) `/metrics` is served, and how it's protected (a bearer token, allowed networks or both) |
| 8311 | Error | (Portal) Metrics are turned on but `/metrics` stays off, with why (no token and no networks, a token file that can't be read or is too short, a network that isn't a range) |
| 8312 | Warning | (Portal) A request for `/metrics` was refused, with the address it came from and why (no or wrong token, not from an allowed network, through a proxy). At most once a minute |
| **8400 to 8449** | | **OpenID Connect provider** (sign in with SHIP for other apps) |
| 8400 | Information | The broker made its signing key, with its `kid` and where it's kept |
| 8401 | Information | An admin announced the next signing key (Prepare next key), with its `kid` and from when Switch now is allowed |
| 8402 | Information | An admin switched to the announced key (Switch now), with the new and old `kid` and until when the old one stays published |
| 8403 | Information | A replaced key was retired: no longer published, and whether it was deleted from the key store (if not, 8406 says why) |
| 8404 | Error | A key `oidc-keys.json` names isn't in the key store any more (a rebuilt or restored DC), so it was dropped; if it was the current key, apps that pin keys must pin the new one |
| 8405 | Error | Nothing is signed for apps: `oidc-keys.json` can't be read, is damaged or couldn't be saved, a key isn't the one it lists, or a key couldn't be made or opened, with why. Written once until it works again; the broker tries again at most every 30 seconds |
| 8406 | Warning | A retired key couldn't be deleted from the key store; it's no longer published or used |
| 8407 | Warning | A key change (Prepare next key, Switch now) was refused, with the admin and why (sign-in too old, too early to switch, a key already announced, the provider off) |
| 8410 | Information | An admin registered an app: its client ID, name, redirect URIs, who may sign in, scopes and whether it needs a second factor |
| 8411 | Information | An admin changed an app: the names of the settings that changed, and who may sign in now |
| 8412 | Information | An admin removed an app |
| 8413 | Information | An app got a new client secret (the old one stops working). Never the secret or its hash |
| 8414 | Warning | An admin tried to set the issuer or register an app in direct LDAP mode, which refuses the provider |
| 8415 | Information | An admin changed the issuer |
| 8416 | Information | An admin was shown a new client secret, once |
| 8420 | Information | The broker signed an ID token for an account to an app, with the key's `kid` |
| 8421 | Warning | No ID token was signed for an account to an app, with why (no such app or no secret, the account expired or locked out, its password must be changed, not in its allowed groups, account state, membership or objectGUID unreadable, sign-in older than `max_age`, no second factor, the key can't be used) |
| 8422 | Warning | The account, its state or a group couldn't be read (one in `AllowedGroups`, `GroupClaimFilter`, or the admin or helpdesk groups); nothing is signed or sent to the app, unless another allowed group confirmed the person |
| 8423 | Warning | The token endpoint refused an app's client secret (never the secret) |
| 8424 | Warning | A group an app's sign-in depends on (in `AllowedGroups`, `GroupClaimFilter`, or the admin or helpdesk groups) wasn't found, or more than one group has that name, so nothing was sent to the app (`temporarily_unavailable`, never a definite no) unless another allowed group confirmed the person |
| 8425 | Warning | Userinfo was refused: the broker issued no sign-in for that person, app and scopes, or it expired (also expected just after a broker restart) |
| 8426 | Warning | The claims of an account couldn't be read (the profile, a role or group), so nothing was sent to the app |
| 8427 | Warning | Recovery readiness or authenticator enrolment couldn't be read, so the app isn't told it |
| 8428 | Warning | An ID token was too long to come back as `id_token_hint`, so the groups (and if need be the profile and email claims) were left out of it; userinfo has them |
| 8429 | Information | The broker signed a back-channel logout token for an app (one session, or all of a person's), with where it goes and the key's `kid` |
| 8450 | Warning | The directory feed couldn't read the directory (cut short or unreadable), so it has no answer |
| 8451 | Warning | An admin turned an app's directory feed on or off (naming the admin and the app) |
| 8452 | Information | An app was given a token for the directory feed |
| 8453 | Warning | An app asked for the directory feed with its right secret while the feed is off for it |
| 8454 | Warning | The token endpoint refused a client secret for an app's directory feed |
| 8455 | Information | An app read the directory feed (a snapshot page or changes, how many items, never what was in them) |
| 8456 | Warning | A directory feed read was refused: no live proof from the app's token, or an admin turned the feed off |
| 8457 | Warning | The directory feed has no answer because a group in the app's settings doesn't resolve to exactly one group (naming it): renamed, deleted or never there |
| 8460 | Warning | An admin turned an app's "Keep SHIP sign-ins alive" on or off (naming the admin and the app; [session activity](session-activity.md)) |
| 8461 | Warning | An app asked to keep SHIP sign-ins alive with its right secret while that's off for it |
| 8462 | Warning | (Portal) `session-chains.json`, the linked sign-ins of each browser, couldn't be read |
| 8463 | Warning | (Portal) `session-chains.json` couldn't be saved |
| 8464 | Warning | (Portal) Session activity calls were refused lately (how many of each `400`, `401`, `403`, `429`), at most once a minute |
| 8466 | Warning | (Portal) `session-chains.json` wasn't read at start because a save had failed (`session-chains.json.stale`); apps whose sign-ins were linked sign in again |
| 8467 | Error | (Portal) `session-chains.json` couldn't be saved, removed, or marked as not current; a restart may bring back links to ended sign-ins |
| 8468 | Warning | (Portal) `session-chains.json` was saved but `session-chains.json.stale` couldn't be removed; the next start still skips the file, and the next save tries again |
| 8430 | Warning | (Portal) `oidc-apps.json`, which apps accounts signed in to lately, couldn't be read; an account-wide sign-out then only reaches apps through sessions still open |
| 8431 | Warning | (Portal) `oidc-apps.json` couldn't be saved |
| 8440 | Warning | (Portal) The signing keys couldn't be read from the broker, with why; the last key set read is served for at most an hour. Once per outage |
| 8441 | Warning | (Portal) The provider (discovery, key set, sign-in, userinfo, sign-out) answers 404, with why (`Ship__Hosting__PublicUrl` not set or not a valid issuer, or the broker's issuer differs from it). Once per reason |
| 8442 | Information | (Portal) An app was told that someone signed out of SHIP (back-channel logout) |
| 8443 | Warning | (Portal) An app refused a back-channel logout (its status code); it isn't sent again |
| 8444 | Information | (Portal) A back-channel logout try failed (busy, a server error, no answer in time); it's tried again shortly |
| 8445 | Warning | (Portal) An app couldn't be told about a sign-out after four tries, so the person may still be signed in there |
| 8446 | Warning | (Portal) The broker didn't sign a back-channel logout token; it's tried again shortly |
| 8447 | Warning | (Portal) Too many back-channel logouts were waiting, so one wasn't sent |
| 8448 | Error | (Portal) A back-channel logout failed unexpectedly |
| 8449 | Information | (Portal) Someone signed out of SHIP with Yes on **Sign out of SHIP?** after signing out of an app |
| **9000s** | | **People search** |
| 9001 | Debug | Someone searched for people, with how many they found (never the search text). Not written to the Application log, which only gets Information and above |
| 9002 | Information | Someone opened a person's card, naming the person by objectGUID |
| 9003 | Warning | A people request was refused because people search is turned off |
| 9004 | Warning | A group in `ExcludeGroups` wasn't found (or the user can't read it), so the search was refused |
| 9005 | Warning | A `SearchBases` entry wasn't found or the user can't read it; it was skipped |
| 9006 | Warning | People search was refused because it couldn't work out which primary groups put accounts in an `ExcludeGroups` group (a group's SID can't be read, or more than 200 groups are nested in it) |
| 9100 | Warning | Portal: an admin's pins file (`pins/<hash>.json`) can't be read or is larger than 64 KB, so that admin's menu shows no pins |
| 9101 | Warning | Portal: an admin's pins couldn't be saved; the pin or unpin wasn't made |

Event 1003 (sign-in throttled) is no longer written; throttling shows up as 1002.

## 8. Troubleshooting

- **install-broker.ps1 is not the one this SHIP portal expects** or **ship-broker.exe doesn't match the expected SHA-256**:
  nothing was installed. Either something between the DC and GitHub changed the download, or the release files were
  replaced after your portal image was built. Try again; if it keeps happening, compare with `SHA256SUMS` and the
  attestation on the release page before installing anything.
- **The GitHub attestation didn't verify**: `gh` on the DC couldn't confirm the file was built by SHIP's release workflow.
  If `gh` simply can't reach GitHub from the DC, run the command again with `-SkipAttestation` added.
- **Couldn't download**: the DC can't reach github.com over HTTPS. Use the offline install in [section 2](#2-install-and-pair-the-broker).
- **Install it for me: WinRM over HTTPS isn't available**: nothing answered TLS on port 5986. Create an HTTPS listener and
  open the firewall ([section 2](#let-ship-install-it-for-you-winrm)), or tick *use HTTP with encryption* on a network you
  trust, or paste the command.
- **Install it for me: the domain controller didn't accept that username and password**: check the password, that the
  account is in Domain Admins, and that it's typed as `DOMAIN\username` or `username@domain`. If the domain blocks incoming
  NTLM, paste the command instead.
- **Install it for me: showed a different HTTPS certificate than the one you confirmed**: the certificate changed between
  the check and the sign-in, or something between the portal and the DC answered instead. SHIP didn't sign in. Check the
  listener's certificate on the DC and start again.
- **Install it for me: couldn't connect**: the name doesn't resolve from the container, or a firewall blocks port 5986 or
  5985 between the portal's host and the DC.
- **Installed and running, but hasn't connected**: the installer shows the broker's latest warning (usually event 3004).
  Check the channel address and that the DC can reach the portal's channel port.
- **Pairing failed: ... 403**: the command was already used, is older than 30 minutes, or a newer one was created. Create
  a new one on the setup page.
- **The remote certificate is invalid**: the address reaches something other than this SHIP portal (or a different
  container instance). Check the host and port.
- **A feature stays off after editing `policy.json`**: look for event 8003 (the edit can't be used, so the last good
  settings stay), 3006 (the file couldn't be read when the service started, so every feature refuses until it's fixed),
  2006 (a setting that can't be read or a misspelled setting name) or 4007 (registration settings that can't be used).
  Settings shows the same problem at the top of each section.
- **mail test fails with a certificate error**: `Host` must match a name on the mail server's certificate, and the DC must
  trust its issuer.
- **mail test fails with a chain or revocation error**: the DC can't download the CA's revocation list. Allow outbound HTTP
  from the DC to the CA's CRL host (for Let's Encrypt, `*.lencr.org`). Don't pin certificates to work around it.
- **Users say they never got a code**: look for event 6002 (why no code was sent) or 6003 (the mail server refused). For
  codes that confirm a new recovery email, 5102 or 5112 (why none was sent) and 5103 or 5113 (the mail server refused).
- **Users say their security answers don't work**: look for event 6102 (why they were refused), 6110 (whether they were
  shown their own questions or decoys, and why) and 6108 (answers SHIP can't read, such as PWM's bcrypt format).
- **Codes from the authenticator app don't work**: almost always the phone's clock (codes are accepted one 30-second step
  either side of the DC's time, so check the DC's time too). Event 1202 or 1215 says why a code was refused, 1207 that codes
  are paused for a while, and 1208 that the stored authenticator can't be read (for example a PWM value encrypted with
  PWM's key, or a lost `authenticator-key.bin`). An admin can reset the user's authenticator in the admin console.
- **Sign in with Microsoft fails**: event 1104 means the DC can't reach `login.microsoftonline.com`; 1103 usually means a
  wrong `TenantId` or `ClientId` or a DC clock that's off; 1102 *no AD account matches its on-premises SID* means the
  `onprem_sid` optional claim is missing from the app registration or the user isn't synced. [entra.md](entra.md#troubleshooting)
  has more.
- To pair with a different portal, run `enroll` again with a new command. To pair a different broker with the portal,
  sign in as an admin and use Unpair in Settings (Broker); the page then shows a fresh setup code. If the broker can't be
  reached to confirm you're an admin, delete `broker.json` from the portal's config folder and restart the container.
