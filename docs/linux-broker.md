# The Linux broker

The broker is the small program next to your directory that does the privileged work, so the SHIP portal holds no directory
credential ([architecture.md](architecture.md)). On Windows it is a service on a domain controller. The Linux broker is the
same program logic over LDAP, for **Samba AD**, **Active Directory** or **OpenLDAP** servers where there's no Windows to install
the service on. It pairs with the portal over the same pinned, outbound-only channel and the same setup page command.

- **What you get over [direct LDAP mode](ldap.md):** the portal container holds no directory password, the broker holds it. And
  the broker holds the signing key for "Sign in with SHIP" ([oidc-provider.md](oidc-provider.md)) in a file, so apps such as
  HomePort can use it against Samba.
- **What you don't get:** the Windows broker acts as each signed-in person (S4U), so Active Directory's own permissions decide
  what they can do. LDAP has no such thing, so the Linux broker binds as one service account and SHIP's own checks limit it,
  exactly like direct LDAP mode. Everything [direct LDAP mode lists as working differently](ldap.md#what-works-differently)
  applies here too: computers, LAPS, BitLocker, the attribute editor, history and a user's sign-ins on every DC
  are shown as unavailable in the portal rather than failing. The admin console can change only accounts in `DirectLdap:AdminOus`.

## Where to run it

**On the machine next to the directory** (the Samba DC, or the OpenLDAP server). **Not on the container host that runs the
portal.** Containers and VMs on one host aren't protected from that host's root, so a broker, Samba and the portal on one Docker
host give no protection if that host is taken over. The point of the broker is lost there; use [direct LDAP mode](ldap.md) if
you have to, which is honest about being weaker. (A home lab that accepts this can run a Samba container and the broker
together on the NAS: it's convenient, and has exactly that limit.)

## Install (systemd)

Needs systemd 247 or later, for `LoadCredential`: Debian 11, Ubuntu 22.04 and newer. On an older one, use the container below.

1. Download `ship-broker-linux-x64` (or `-arm64`) and `SHA256SUMS` from the
   [release](https://github.com/joshlove007/SHIP/releases) that matches your portal, check the hash, and install it. The portal and
   the broker must be the same version. `gh attestation verify ship-broker-linux-x64 -R joshlove007/SHIP` also checks where it came from.

   ```sh
   sha256sum --check --ignore-missing SHA256SUMS
   sudo install -m 0755 ship-broker-linux-x64 /usr/local/bin/ship-broker
   ```

2. Make a service account in the directory with only the rights you need ([ldap.md](ldap.md#rights-for-the-service-account)),
   never a Domain Admin. Put its password on one line in a file, and the directory's CA (Samba: `/var/lib/samba/private/tls/ca.pem`)
   next to it:

   ```sh
   sudo useradd --system --home-dir /var/lib/ship-broker --shell /usr/sbin/nologin ship-broker
   sudo install -d -m 0750 -o root -g ship-broker /etc/ship-broker
   sudo install -m 0640 -o root -g ship-broker /path/to/password-file /etc/ship-broker/bind-password
   sudo install -m 0640 -o root -g ship-broker /var/lib/samba/private/tls/ca.pem /etc/ship-broker/ca.pem
   ```

3. Install [`ship-broker.service`](../deploy/linux/ship-broker.service), set the `Ship__Ldap__*` lines in it
   (keep their quotes: without them a DN with a space, such as `OU=Service Accounts`, is cut short), and start it:

   ```sh
   sudo install -m 0644 ship-broker.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now ship-broker
   ```

   Then check the directory connection. The variables in the unit are set only for the service, so give `check` the same
   values as your unit (with the password file in place of the service's own copy of it); it prints `OK: signed in to ...`:

   ```sh
   sudo -u ship-broker env SHIP_BROKER_DATA=/var/lib/ship-broker \
     SHIP_LDAP_BIND_PASSWORD_FILE=/etc/ship-broker/bind-password \
     Ship__Ldap__Server=dc1.example.com Ship__Ldap__Flavor=Samba \
     "Ship__Ldap__BaseDn=DC=example,DC=com" \
     "Ship__Ldap__BindDn=CN=svc-ship,CN=Users,DC=example,DC=com" \
     Ship__Ldap__CaCertificateFile=/etc/ship-broker/ca.pem \
     ship-broker check
   ```

   If you put the settings in `ldap.json` in the data folder instead of the unit, leave the `Ship__Ldap__*` values out.

4. In the portal's setup page choose the broker option, copy the enrollment token and pair, on this machine:

   ```sh
   sudo -u ship-broker SHIP_BROKER_DATA=/var/lib/ship-broker ship-broker enroll SHIP1.xxxxxxxx
   ```

   The running broker connects within about five seconds. Make the portal's channel port reachable from this machine (outbound
   only; see [broker.md](broker.md#1-make-the-channel-port-reachable-from-the-dc)).

## Install (container)

The image is the same program: `ship-broker run` is its main process. A compose service looks like this:

```yaml
services:
  ship-broker:
    image: your-image-with-ship-broker      # the release binary on any glibc base image with libicu, run as a non-root user
    command: ["ship-broker", "run"]
    volumes:
      - broker-data:/data                     # all of the broker's state; mode 0700, owned by the user it runs as
      - ./ca.pem:/etc/ship/ca.pem:ro
    environment:
      Ship__Ldap__Server: dc1.example.com
      Ship__Ldap__Flavor: Samba
      Ship__Ldap__BaseDn: DC=example,DC=com
      Ship__Ldap__BindDn: CN=svc-ship,CN=Users,DC=example,DC=com
      Ship__Ldap__CaCertificateFile: /etc/ship/ca.pem
    secrets: [ship_ldap_bind_password]        # read from /run/secrets/ship_ldap_bind_password
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck:
      test: ["CMD", "ship-broker", "check"]
      interval: 5m
volumes:
  broker-data:
secrets:
  ship_ldap_bind_password:
    file: ./secrets/ship_ldap_bind_password.txt
```

Pair it once with `docker exec <container> ship-broker enroll <token>`.

## Settings

| Setting | Meaning |
|---|---|
| `SHIP_BROKER_DATA` | The data folder, `/data` by default. Mode 0700; a link, or a folder owned by someone else, is refused (event 3001) |
| `SHIP_BROKER_POLICY` | `policy.json`'s place when it shouldn't be in the data folder (for example a read-only mount) |
| `Ship__Ldap__*` or `ldap.json` in the data folder | The directory: `Flavor`, `Server`, `Security`, `Port`, `BaseDn`, `BindDn`, `CaCertificateFile`, `PasswordPolicyDn`. Read as strictly as direct LDAP settings ([ldap.md](ldap.md#2-the-connection)); a password in either is refused. The environment wins over the file |
| `SHIP_LDAP_BIND_PASSWORD_FILE` | The service account's password file (`/run/secrets/ship_ldap_bind_password` by default). Read for every new connection, so a rotated password applies without a restart |

`policy.json` is the same file as on a DC and is edited in the portal's Settings, with the **Direct LDAP** section
(`DirectLdap:AdminOus`, `ProtectedGroups`, `RecoveryEmailAttribute`) deciding how far the service account's rights are used.

Commands: `ship-broker enroll <token>`, `check` (tries the connection and says what's wrong), `sessions rotate-key`, `version`, and `run`
(also what no argument does).

## What's in the data folder

All files are mode 0600 in a 0700 folder. There's no DPAPI or key store on Linux, so what protects them is the folder's
permissions, and the volume's if it's a Docker volume. Treat the folder and its backups like the secrets they hold.

| File | Holds | If it's lost |
|---|---|---|
| `broker.json`, `identity.pfx` | The portal's address and certificate pin, and the broker's channel certificate with its key | Pair again |
| `master.key` | Seals the SMTP password, push tokens, saved security answers and push destinations (AES-GCM, a key per purpose) | Those are entered or set up again |
| `answer-pepper.bin`, `authenticator-key.bin`, `secure-link-key.bin` | Random keys | Users set up security questions or authenticators again; old "Wasn't me" links stop working |
| `ticket-key.bin`, `*-used.bin` | The session key and the single-use token lists | Everyone signs in again |
| `oidc/`, `oidc-keys.json` | "Sign in with SHIP" signing keys (RSA-3072) and which is current | A new key is made; apps pin it again |
| `policy.json`, `queries.json`, `reminders.json`, `cleanup.json`, `family.json` | Settings and state | As on a DC |
| `activity/` | The activity log | Past activity is gone; a new log starts |
| `authenticators/`, `passkeys/`, `responses/`, `push/` | Per-user authenticators, passkeys, answers and push destinations | As in [direct LDAP mode](ldap.md#what-works-differently) |

Unlike the Windows broker, the channel key and the signing keys can be copied by anyone who can read this folder, because Linux has
no store for a key nobody can export. Keep the folder to the broker's own user.

## Backups

**Settings > Backup** writes an encrypted copy of what a rebuilt broker needs, on the broker's own computer: **Back up now**, or
a schedule. The portal only sends the command and shows the file's name, size and time.

1. On your own computer, make a key pair. Keep the private half offline; SHIP only needs it for a restore.

   ```bash
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc -out backup-private.pem
   openssl pkey -in backup-private.pem -pubout -out backup-public.pem
   ```

2. Paste `backup-public.pem` into **Public key** and save. **Folder** is `backups` in the data folder unless you name another
   local folder you've already made (not a system folder). Under systemd, a folder elsewhere also needs `ReadWritePaths=` in the service; in a container it needs a volume.
3. Copy the files to another machine. The newest **Backups to keep** stay in the folder.

In a backup: `policy.json`, `ldap.json`, `master.key`, the authenticator key and security answer pepper, the saved SMTP password
and push tokens, per-user authenticators, passkeys, answers and push destinations, and the queries, reminders, cleanup, family, offboarding, admin alert
and invite files.
Not in it: the "Sign in with SHIP" signing keys (apps pin the new one), the pairing with the portal (pair again), the session and
"Wasn't me" keys and used-link lists (made again), and the activity log. The directory itself isn't SHIP's data: back up your
domain controllers (or Samba) too. The service account's password file is outside the data folder and isn't in a
backup either.

To restore, stop the broker, put the backup and the private key where the broker's user can read them, and run:

```bash
ship-broker restore /path/ship-backup-20260101-023000Z.shipbak /path/backup-private.pem
```

(In a container: `docker compose run --rm <service> restore ...`.) It lists what's in the backup and asks before changing anything,
copies what's there now to `before-restore-...` in the data folder, and asks for the key's passphrase. Delete the private key file
afterwards, then start the broker. A file made with your public key by someone else opens too, so restore only backups from a place
you trust.

Like a settings import, a restore never makes SHIP ask to confirm it's you less often: where the `policy.json` there now has a
stronger choice (the switch, the hours, a group, or a feature's own "how recent" limit) than the backup's, it stays, and the
restore says so. On a computer with no `policy.json` yet, the backup's goes back as it was. A policy from before the switch, with
`RequireFreshSignIn`, restores as usual.

## Logs and events

Everything goes to stdout, one line per event, with the same event IDs as the Windows broker's Application log
([broker.md](broker.md#7-event-ids)): `2026-12-30T12:00:00.000Z warn [3004] Couldn't reach the SHIP portal ...`. Under systemd the
journal gets the priorities instead, so `journalctl -u ship-broker` and `-p warning` work. The IDs 3002 to 3006 mean what they do on
Windows (3003: the pinned certificate isn't in `identity.pfx`). 3202, 3208 and 3220 come from the directory settings, the password
file and a normal start. SHIP's **audit forwarding** to syslog works as on a DC.

### The activity log

The broker also keeps every SHIP event (Information and above) in `activity/` in the data folder, which is what the portal's
**Activity** page reads. It only ever appends; each line holds the hash of the line before it, in eight files of 8 MB at most
(the oldest is deleted when a new one starts). `ship-broker activity verify` checks the whole chain, and the broker does the same
at every start: event 7506 names the first entry that was changed, removed or moved (and how many), event 7510 a line a crash or
a full disk left unfinished, and event 7508 logs the newest record's hash.

The hashes aren't keyed, so this catches edits and damage, not someone who can write the folder and rebuild the chain or cut off
the newest lines. For that, keep the 7508 lines somewhere the broker can't change (audit forwarding to a syslog server does) and
compare them.

## Upgrading

Upgrade the portal and the broker together, as on Windows: stop the service, replace `/usr/local/bin/ship-broker`, start it. The
data folder is untouched.
