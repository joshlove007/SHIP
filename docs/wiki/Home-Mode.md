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

## Adding a person

**People, Add a person** is one screen: their name, a username SHIP suggests (with a number added if it's taken), a password,
and **Is this a child?** You don't choose where the account goes. SHIP puts it in the top-level OU called **People** (SHIP
Directory has one), otherwise the Users container, and adds them to **HomePort Users** when that group exists and doesn't
give admin rights (if it's SHIP's admin group or nested in it, the screen says they won't join). It is created as you, so your own directory rights decide whether it works.

For a child, turn on family accounts first (Settings, Family accounts). The account then goes in the kids' OUs, you can pick
their parent and the hours they may sign in, and a template set for new kids is used. Creating a user in a chosen OU (from
Browse, under Advanced) still opens the full New user wizard.

## Someone's page

Opening a person shows their status and the main actions (unlock when locked out, reset password, pause for a child,
disable), then their details, their apps (the tiles their groups give them), recent sign-ins and lockouts, the devices
signed in to SHIP, and, for a child, their parents and sign-in hours. Directory details stay out of the way: turn on
**Advanced** for the OU and distinguished name, the Account, History, Permissions and All attributes tabs, each domain
controller's sign-in records and the More menu (copy, rename, move, delete). SHIP remembers the switch for each admin.
It only changes what the page shows, never what you're allowed to do.

## The People list

Windows' own accounts (Administrator, Guest, krbtgt and the like) are left off the list; searching for one by name still
finds it, and the account you're signed in with always shows. Admin accounts are marked **Admin**.

## First setup

Setup asks **Who is SHIP for?** while it is open. Choose **Home and homelab** and it asks where your people and groups live:

- **Use my existing AD.** A Windows domain or Samba you already run. Setup continues as before (a broker on the domain
  controller, or direct LDAP).
- **Set up a built-in directory.** SHIP Directory: a home directory in one container, with the accounts and groups for your
  household and the small SHIP broker that lets SHIP manage them, so you don't need Windows Server. Apps such as Jellyfin,
  Nextcloud, Gitea and Portainer sign in against it over LDAP. Start the container (its guide has the compose file), then
  setup shows a pairing command to run on the machine that runs it (`docker exec ship-directory ship-broker enroll ...`),
  like pairing any other broker. The directory should run on a different machine from SHIP if you can: a broker keeps
  directory passwords out of the portal only when the two are not on the same host.

### Full domain controller (off by default)

With the built-in directory, one switch decides how much it does on your network:

| | Directory for apps (default) | Full domain controller |
|---|---|---|
| Answers | LDAP and LDAPS (ports 389 and 636) | Also DNS, Kerberos sign-in and file sharing (SMB) |
| Windows PCs can join, Group Policy | No | Yes |
| Network | An ordinary container, no address of its own | Needs an IP address of its own (a Docker macvlan network), and a small step on the server so it can still reach the container |
| Looking after it | Little | More: your PCs must use it for DNS, and it is a real domain controller |

Leave it off unless you want to join Windows PCs. You can switch later in either direction and your accounts, groups and
passwords stay as they are; moving the container to or from its own address is a change to its network settings, which the
directory's guide describes. Settings, General, Mode keeps SHIP's note of your choice.

## Switching modes

Settings, General, Mode: pick the other one and press **Save mode**. It asks for a recent sign-in like other portal
settings and is written to the event log (event 8050). Nothing is deleted either way.

## Groups, and the groups for HomePort

**Groups** has a **Quick group** box in both modes: type a name (and what it is for, if you like) and press **Create group**.
It makes a security group in the Groups OU if the directory has one, otherwise the Users container. Open the group afterwards to add people, or other groups, on its
**Members** tab; a person's own page has a **Member of** tab to add them to groups, the other way round. Groups inside groups
work the same way (add a group as a member), and removing is the same list with a tick box.

**Settings** > **Dock** (where HomePort is paired) has **Groups for HomePort**, in Home mode or once a portal is paired. HomePort gives each person a level (Admin, Co-Admin, Super User,
Power User, User or Guest) and links each level to one SHIP group. SHIP suggests the matching groups, named exactly:

| HomePort level | SHIP group |
|---|---|
| Admin | HomePort Admins |
| Co-Admin | HomePort Co-Admins |
| Super User | HomePort Super Users |
| Power User | HomePort Power Users |
| User | HomePort Users |
| Guest | HomePort Guests |

**Create the missing groups** makes whichever are not there yet (it never touches one that is). Then, in HomePort, link
each level to the group of the same name and put people in the group for their level.

## Connecting apps

See [Connect an app](Connect-an-App.md) for read-only LDAP accounts for Jellyfin, Nextcloud, Gitea, Portainer and others.
