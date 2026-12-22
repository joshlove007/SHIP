<p align="center">
  <img src="https://raw.githubusercontent.com/joshlove007/SHIP/main/docs/branding/ship-mark-128.png" alt="SHIP" width="96">
</p>

# SHIP: Self-Hosted Identity Portal

Self-service passwords and a modern web console for Active Directory, built to replace PWM and LDAP Account Manager in
homelabs, families and small businesses. **The container holds no directory credentials:** a small broker service on a
domain controller checks proof from the person asking and does the work as them (Windows S4U), so Active Directory's own
permissions apply.

![A user's page in the SHIP admin console](https://raw.githubusercontent.com/joshlove007/SHIP/main/docs/screenshots/admin-user-lockout.png)

- **Self-service:** forgotten password (email or push codes, security questions, authenticator apps), change password
  with a live checklist and breached-password check, registration, My profile, Sign in with Microsoft Entra ID
- **Admin console:** users, groups, computers and OUs, LAPS and BitLocker, queries and bulk actions, AD Recycle Bin,
  fine-grained password policies, delegation, lockout source finder, stale accounts, reports
- **Helpdesk and family accounts:** check the caller first, then reset or unlock; kids' accounts with schedules and
  My family for parents
- **Setup wizard** that finds your domain controller and installs the broker for you

## Quick start

```yaml
services:
  ship:
    image: joshlove007/ship:<version>   # the newest release tag; :latest arrives with 1.0
    container_name: ship
    restart: unless-stopped
    ports:
      - "8091:8080"   # website: put this behind your reverse proxy
      - "8443:8443"   # broker channel: LAN only, never through the proxy
    volumes:
      - ./config:/config
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

Run `chown 1654:1654 config` first (the container runs as that user), start it, put it behind a reverse proxy that passes
WebSockets through, and open `/setup`.

## Tags

- `X.Y.Z` (and `X.Y.Z-beta.N` before 1.0): releases. Each knows the broker release built with it, so its setup page can
  install that broker for you.
- `latest`: the newest release, from 1.0 on.
- `main` and `sha-...`: builds of the main branch, for testing. They show the manual broker install steps instead.

Images are built for `linux/amd64` and `linux/arm64`, run as a non-root user and work with a read-only root filesystem.

## More

- Source, issues and releases: [github.com/joshlove007/SHIP](https://github.com/joshlove007/SHIP)
- Step-by-step guides: [the wiki](https://github.com/joshlove007/SHIP/wiki)
- Every container setting: [docs/deployment.md](https://github.com/joshlove007/SHIP/blob/main/docs/deployment.md)
- Security reports: [SECURITY.md](https://github.com/joshlove007/SHIP/blob/main/SECURITY.md)
- License: Apache 2.0
