# Where to run what

SHIP has two parts, and where each one runs decides how much a break-in costs you.

| Part | Runs on | Holds |
|---|---|---|
| **Portal** (website) | The **container host**: your NAS or Docker server, behind the reverse proxy | Sessions, settings and, in direct LDAP mode only, the directory password |
| **Broker** | The **identity box**: the machine next to the directory (the domain controller, the Samba server, the OpenLDAP server) | The directory credential, the keys and the privileged work |

The portal is the part that faces the internet, so it is the one most likely to be attacked. It never holds a directory
credential: it asks the broker, which connects out to it, and a taken-over portal can only ask for what SHIP's checks allow.

## Why not everything on the container host?

Containers and virtual machines on one host aren't protected from that host's administrator account. If the portal, the broker and
the directory (a Samba container, or a domain controller VM) all live on the Docker host, someone who gets root on the host gets
all three, and the split bought you nothing.

- **Best:** the broker runs on the directory's own machine. A Windows domain controller uses the Windows broker service; a Samba or
  OpenLDAP server uses the [Linux broker](https://github.com/joshlove007/SHIP/blob/main/docs/linux-broker.md).
- **Works, with a known limit:** a home lab that runs Samba and the broker as containers on the same box as the portal. It's
  convenient and keeps the portal credential-free, but the host is the weak point, so keep it patched and its admin login locked down.
- **Weaker, simplest:** [direct LDAP mode](https://github.com/joshlove007/SHIP/blob/main/docs/ldap.md), where the portal container
  holds the service account's password itself.
