# Upgrading

A SHIP version is a pair: the portal image and the broker release with the same version number. Each portal image knows
the SHA-256 of its own broker, so the usual order is **portal first, then broker**.

## 1. Before you start

1. Read the [release notes](https://github.com/joshlove007/SHIP/releases) for the versions between yours and the new one.
2. Copy the portal's config folder somewhere safe (it's plain files; SHIP writes no automatic backups):
   `sudo cp -a config config.backup-$(date +%F)`.
3. Optional: on the DC, copy `C:\ProgramData\SHIP Broker` too (`policy.json`, the encrypted mail password and the files
   SHIP keeps there).

## 2. Upgrade the portal

1. Change the `image:` tag in `compose.yaml` to the new version, for example `joshlove007/ship:1.0.1`.
2. Pull and recreate the container:

   ```bash
   docker compose pull
   docker compose up -d
   ```

3. Check `docker ps` shows `(healthy)` and the site loads.

## 3. Upgrade the broker

When the broker isn't the version the new portal was released with, the setup page and the directory admin console say
**Broker update available** and show an update command (like the install command, without a pairing token).

1. Copy the command.
2. On the DC, open PowerShell with **Run as administrator** and paste it.
3. It stops the service, installs the new `ship-broker.exe` in a fresh `C:\Program Files\SHIP Broker` folder (the old
   one becomes `SHIP Broker.previous`), starts the service again and waits until it has reconnected. The pairing,
   `policy.json` and the mail password stay as they are, and so do signed-in sessions: the broker keeps the key it signs
   them with in `ticket-key.bin`, so nobody is signed out. The exception is the upgrade to the first version that keeps
   that file, which makes the key when it starts: everyone signs in again once, then never again for an upgrade.
4. The update notice disappears once the broker reconnects with the new version.

Add `-WhatIf` to the command to see what it would do first. If the DC can't reach github.com, use the offline install
from [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#2-install-and-pair-the-broker) with the new version's files.

## 4. Rolling back

**Portal:** put the previous tag back in `compose.yaml` and run `docker compose up -d`. If the new version changed files
in the config folder in a way the old one can't read, stop the container and restore the copy from step 1 first.

**Broker:** on the DC, from PowerShell as administrator:

```powershell
Stop-Service 'SHIP Broker'
Rename-Item 'C:\Program Files\SHIP Broker' 'SHIP Broker.failed'
Rename-Item 'C:\Program Files\SHIP Broker.previous' 'SHIP Broker'
Start-Service 'SHIP Broker'
```

Roll the portal back too, so the two versions match again (the portal would otherwise offer the newer broker as an
update). Delete `SHIP Broker.failed` once you're happy. Going back to a broker from before `ticket-key.bin` signs everyone
out, and it refuses a `policy.json` with a `Sessions` section, so remove that section first if you added one.

## Things to know

- **Never reuse a version.** Release files are never replaced; every image pins their hashes, so a fix always comes as a
  new version.
- **`main` images** (`joshlove007/ship:main`) aren't releases. They show the manual broker steps instead of an update
  command; use them for testing only.
- **Restarts and upgrades keep people signed in.** To sign everyone out on purpose, run
  `ship-broker sessions rotate-key` twice on the DC (see [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#sessions-the-session-ticket-key)).
- **An install folder the script can't trust** (changed by someone other than SYSTEM and Administrators) is moved aside
  as `SHIP Broker.untrusted-<date and time>` and logged as event 3106. Look at it, then delete it.
- To remove the broker completely, see [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#4-uninstalling).
