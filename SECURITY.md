# Security policy

SHIP manages passwords and directory accounts, so security reports are very welcome.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting instead:
[Report a vulnerability](https://github.com/joshlove007/SHIP/security/advisories/new).

Include what you found, how to reproduce it and what an attacker could do with it. You'll get a reply within a few days.

## Supported versions

Only the latest image (`joshlove007/ship:latest`) and the latest broker release get security fixes.

## Design principles

- The portal container never holds a credential that can change Active Directory on its own.
- Every directory change is verified and performed by the broker on the domain controller.
- No secrets in configuration files, environment variables, logs or automatic backups.

See [docs/architecture.md](docs/architecture.md) for details.
