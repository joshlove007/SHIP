# Security policy

SHIP manages passwords and directory accounts, so security reports are very welcome.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting instead:
[Report a vulnerability](https://github.com/joshlove007/SHIP/security/advisories/new).

Include what you found, how to reproduce it and what an attacker could do with it. You'll get a reply within a few days.

Never include real passwords, setup codes, pairing commands (`SHIP1....` tokens) or private keys in a report.

## Supported versions

Security fixes go into the newest release only: the newest `joshlove007/ship` image tag on Docker Hub and the broker
release with the same version on the [releases page](https://github.com/joshlove007/SHIP/releases). Until 1.0 these are
prereleases (`0.1.0-beta.N`); from 1.0 on, `joshlove007/ship:latest` is the newest release. Update the portal first, then
the broker with the command the setup page or the admin console shows ([docs/broker.md](docs/broker.md#3-upgrading)).

## Design principles

- With the broker, the portal container never holds a credential that can change Active Directory on its own. Direct
  LDAP mode is the documented exception: there the container holds one least-privilege service account
  ([docs/ldap.md](docs/ldap.md)).
- Every directory change is verified and performed by the broker on the domain controller, as the signed-in person (S4U)
  wherever it can, so Active Directory's own permissions apply.
- Fail closed: missing, unreadable or ambiguous data and settings are refused, never treated as permissive.
- No secrets in configuration files, logs or automatic backups. The few secrets SHIP needs (the SMTP password, push
  tokens) are write-only, encrypted at rest and tied to the server they were entered for.
- Broker releases are pinned by SHA-256 in each portal image and carry a GitHub artifact attestation.

See [docs/architecture.md](docs/architecture.md) for details.
