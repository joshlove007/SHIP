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

## Troubleshooting

- **Pairing failed: ... 403**: the command was already used, is older than 30 minutes, or a newer one was created. Create
  a new one on the setup page.
- **The remote certificate is invalid**: the address reaches something other than this SHIP portal (or a different
  container instance). Check the host and port.
- Broker logs go to the Windows **Application** event log (source *SHIP Broker*).
- To pair with a different portal, run `enroll` again with a new command. To pair a different broker with the portal,
  delete `broker.json` from the portal's config folder and restart the container (an admin option in the UI will replace this).
