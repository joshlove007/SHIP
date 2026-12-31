# SHIP Directory

[SHIP Directory](https://github.com/joshlove007/SHIP-Directory) is an image that runs a Samba Active Directory domain
controller and SHIP's [Linux broker](linux-broker.md) together, set up for a home lab. Start the container, then pair it from
SHIP's setup page like any other broker. It's the "SHIP Directory compose profile" the Linux broker issue (#322) asked for: SHIP
itself never becomes an LDAP server, the directory is Samba's.

The broker is built from this repository when the image is built. Nothing pins the version: the image takes SHIP's `main` unless
it's given another ref (`SHIP_REF`), and until the [Linux broker](linux-broker.md) is merged into `main`, SHIP Directory's builds
take its branch, `feature/linux-broker-ci`. The broker and the portal must be the same version, so check what an image carries:
`docker exec ship-directory cat /usr/share/ship-directory/ship-commit.txt`.

**Where it runs matters.** The point of a broker is that the portal holds no directory credential, which only helps if the
directory isn't on the same host as the portal ([where to run what](wiki/Where-to-run-what.md)). A home lab that runs both on one NAS
keeps the portal credential-free but isn't protected if that host is taken over. A small separate machine is better.

## Pairing

1. The user starts the container (no SHIP involved yet).
2. In SHIP's setup they choose the broker. The page shows the enrollment command. For the container it is
   `docker exec ship-directory ship-broker enroll <token>`, run on the machine that runs the container.
3. The broker, already running and waiting, connects within about five seconds. The token, the pinned portal certificate and the
   channel are exactly those of the Windows broker: nothing about pairing changed for this.

The container must be able to reach the portal's channel port (the address in the token). With the full domain controller profile
that means the macvlan shim described in the setup text, because a macvlan container can't reach its own host.

## The setup text

The plain-language explanation of the two network profiles, what each adds and costs, what the user must provide for the second
one, and the pairing steps live in [`directory/setup-profiles.json`](directory/setup-profiles.json). It is the same file as
`shared/setup-profiles.json` in the SHIP Directory repository, which is its source of truth; copy it over when it changes. A test
(`DirectorySetupProfilesTests`) checks its shape, so a page that reads it can rely on it.

Shape (`schemaVersion` 1):

| Field | Meaning |
|---|---|
| `intro` | One paragraph for the top of the choice |
| `pairing` | `title`, `steps` (plain sentences), `command` (with a `{token}` placeholder), `containerName`, `waitSeconds` |
| `profiles[]` | Exactly one has `default: true` (`apps`). Each has `id`, `title`, `summary`, `adds[]`, `costs[]`, `ports[]`, `network` (`bridge` or `macvlan`), `needs[]`, `switchLater`, `composeFile` and `environment` |
| `needs[]` | What the user must give: `id`, `env` (the variable in the compose `.env` file), `label`, `hint` and an `example`. For the full domain controller: an IP address, the subnet, the router's address and the parent network interface |
| `profiles[].hostShim` | Only on the full domain controller: `title`, `why`, `steps[]`, `doc`. The step that lets the server and the container reach each other |

A setup page can show the two cards with the default selected, render `needs` as a small form for the second one, and turn the answers
into the `.env` file for `compose.full-dc.yaml`. Nothing here is a setting inside SHIP: it is help text for choosing and
starting the container.
