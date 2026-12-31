# Home and homelab mode

SHIP can be set up for a home or a homelab instead of a company. The choice only changes what the admin console puts up
front. It never changes who may do what, it deletes nothing, and you can switch any time in **Settings, General, Mode**.
Installs from before this existed stay in **Company AD** and look exactly as they did.

## What changes in Home mode

- **People and apps up front.** The console's menu starts with **People** and **Groups**. Everything else (computers,
  Browse and the OU tree, queries, reports, stale accounts, deleted objects, password policies, and so on) sits under
  **Advanced**, a heading you click to open. It opens by itself when you are working in one of those pages.
- **Settings are tidied the same way.** Sign-in and security, password recovery, email and the directory connection stay in
  view. Delegation, helpdesk tiers, fine-grained password policies, the recycle bin, queries, history and the other
  enterprise sections move under **Advanced**. Searching Settings still finds all of them.
- **Safer starting choices.** The setup wizard's sign-in step starts with authenticator codes **required for admins**, so a
  stolen admin password is not enough. Nothing is saved until you press Save. Anyone may still use Microsoft sign-in instead
  if you set that up under Settings, Sign in with Microsoft.

## First setup

Setup asks **Who is SHIP for?** while it is open. Choose **Home and homelab** and it asks where your people and groups live:

- **Use my existing AD.** A Windows domain or Samba you already run. Setup continues as before (a broker on the domain
  controller, or direct LDAP).
- **Set up a built-in directory.** A small Samba AD that runs as a container next to SHIP, so you don't need Windows Server.
  Apps such as Jellyfin, Nextcloud, Gitea and Portainer sign in against it over LDAP. Setup goes to the direct LDAP form with
  Samba already chosen.

### Full domain controller (off by default)

With the built-in directory, one switch decides how much it does on your network:

| | Directory for apps (default) | Full domain controller |
|---|---|---|
| Answers | LDAP and LDAPS on the usual ports | Also DNS, Kerberos and file sharing (SMB) |
| Windows PCs can join | No | Yes |
| Network | An ordinary container | Needs an IP address of its own (a macvlan network on the NAS) |
| Looking after it | Little | More: your PCs must use it for DNS |

Leave it off unless you want to join Windows PCs. You can turn it on or off later in Settings, General, Mode (moving the
container to its own address is a change to its compose file, which the directory's guide describes).

## Switching modes

Settings, General, Mode: pick the other one and press **Save mode**. It asks for a recent sign-in like other portal
settings and is written to the event log (event 8050). Nothing is deleted either way.

## Groups, and the groups for HomePort

**Groups** has a **Quick group** box in both modes: type a name (and what it is for, if you like) and press **Create group**.
It makes a security group in the Users container. Open the group afterwards to add people, or other groups, on its
**Members** tab; a person's own page has a **Member of** tab to add them to groups, the other way round. Groups inside groups
work the same way (add a group as a member), and removing is the same list with a tick box.

In Home mode, Groups also shows **Groups for HomePort**. HomePort gives each person a level (Admin, Co-Admin, User or Guest)
and links each level to one SHIP group. SHIP suggests the matching groups, named exactly:

| HomePort level | SHIP group |
|---|---|
| Admin | HomePort Admins |
| Co-Admin | HomePort Co-Admins |
| User | HomePort Users |
| Guest | HomePort Guests |

**Create the missing groups** makes whichever are not there yet (it never touches one that is). Then, in HomePort, link
each level to the group of the same name and put people in the group for their level.

## Connecting apps

See [Connect an app](Connect-an-App.md) for read-only LDAP accounts for Jellyfin, Nextcloud, Gitea, Portainer and others.
