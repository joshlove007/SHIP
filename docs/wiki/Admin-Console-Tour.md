# Admin console tour

The directory admin console (**Admin** in the top bar) is SHIP's version of Active Directory Users and Computers, in the
browser and on a phone. Members of the admin group (chosen in the setup wizard, or **Settings › Directory admin**) can
open it.

Everything you do here runs **as you**, through S4U on the DC, so Active Directory's own permissions decide: a delegated
admin sees and changes exactly what ADUC would let them. Sensitive actions (password resets, changes to protected
accounts) ask you to sign in again if your last sign-in is older than **Recent sign-in for sensitive changes** (15
minutes by default). If **Admin access** limits the console to your networks, it only opens from there.

The menu on the left has four groups: **Directory**, **Investigate**, **Manage** and **More**.

## Overview

**Admin** opens on **Overview**: who is locked out, whose password is about to expire, who has no authenticator app, which
accounts look unused, whether the broker is connected, and the latest changes. Each figure opens the list or report behind
it. Every tile loads by itself, as you. The answers are remembered for a few minutes (one for lockouts), so coming back
doesn't read and log everything again; choose **As of** to read a tile afresh. In Home mode there is also a **Kids** tile,
and once HomePort is paired a **HomePort groups** tile.

## Find anything: Ctrl+K

Press **Ctrl+K** (Cmd+K on a Mac), or the search button in the top bar, anywhere in SHIP. Type a name to jump to a user,
group or computer, a page, or a Settings section, or to act straight away: "reset password for bob", "unlock bob".
**Pin** objects and queries from their page to keep them under **Pinned** in the menu and in the palette.

![The command palette](images/command-palette.png)

## Directory

### Users

Search by name, username, sign-in name or email. Chips at the top find locked-out, disabled and inactive accounts across
the directory. Each row's menu has the common actions; **New user** opens a wizard that suggests ADUC-style names, checks
they're free as you type, and can start from a template (**Settings › Object templates**). **Export…** downloads the list
as CSV or LDIF.

![The Users list](images/admin-users.png)

### A user's page

The header shows the account's state at a glance (locked out, disabled, password expiry, whether they've set up security
questions or an authenticator), with **Reset password**, **Disable** or **Enable**, and **More** for copy, rename, move and
delete. The page also lets you sign them out of SHIP everywhere, clear their security questions and reset their
authenticator app. A locked-out account gets a card with **Unlock**, **Reset and unlock…** and **Find where the lockouts come from**.

![A locked-out user's page](images/admin-user-lockout.png)

**Lock down** (for a compromised account) and **Offboard** (for someone leaving) show what will happen first, then:

- disable the account and set a random password nobody knows;
- sign them out of SHIP everywhere;
- remove their authenticator app, security questions and push channel.

**Offboard** also removes their groups (the primary group stays) and can move the account to another OU. The groups are
recorded by SHIP, so **Add them back** in the same window restores them (admin, help desk and protected groups you add by
hand). Nothing is deleted.

The tabs:

| Tab | What's there |
|---|---|
| **Overview** | Account, password and contact details, their sign-ins and bad passwords on **every** DC, and where lockouts came from (from the PDC emulator's Security log, for admins in Event Log Readers) |
| **Account** | Expiry, logon hours, "Log on to" workstations, "User cannot change password", smart card, "sensitive and cannot be delegated" and the other account options |
| **Groups** | Membership, with add and remove |
| **Contact & organization** | Phones, address, title, department, manager and direct reports. In Home mode it's **Contact**: no job title, department or company, and the manager is shown as **Parent** |
| **History** | When each attribute changed, from replication metadata, and SHIP's own activity on the object |
| **Permissions** | The owner and every permission entry, decoded like ADUC's Advanced Security, with risky entries highlighted and **Check effective access** |
| **All attributes** | Every attribute the object's class allows, with editors by type. Secrets (passwords, LAPS, BitLocker, `pwm*`) are never shown here |

**Reset password** generates a password that meets the user's own rules (their fine-grained policy, the domain's and
SHIP's) or takes one you type, can make them change it at next sign-in, unlock them and email them a notice (never the
password). The receipt lists exactly what was applied and shows a generated password once.

![The reset password receipt](images/admin-reset-password.png)

### Groups and computers

Groups show their members (large groups page through ranged membership) and their own groups. Computers have
**LAPS** (Windows LAPS, encrypted or not, and legacy LAPS) and **BitLocker** tabs: every reveal is audited.
**Find a BitLocker recovery key** on the Computers page takes the first 8 characters of a key ID and searches when you press Find (each search is recorded).

### Browse

The OU tree, with what's in each OU. **New** creates users, groups, OUs, contacts and computers there; **Advanced** also
shows what ADUC hides without Advanced Features. OUs have **Delegate control** (see
[Helpdesk and delegation](Helpdesk-and-Delegation.md)).

![Browse with the OU tree](images/admin-browse.png)

## Investigate

### Queries

A built-in pack (locked out, disabled, passwords expiring or that never expire, never signed in, inactive users and
computers, `adminCount=1`, Kerberoastable and AS-REP roastable users, unconstrained delegation, empty groups, computers
without security updates and more), each explaining why it matters, plus queries you build and save for yourself or for
every admin. Results export as CSV or change in bulk (enable, disable, unlock, add to or remove from a group, move, set an
allowed attribute, expire LAPS passwords), always after a dry run that lists what would change.

![Queries](images/admin-queries.png)

### Activity

Everything SHIP did, read from the broker's event log on the DC (with the Linux broker or direct LDAP, from SHIP's own
hash-chained [activity log file](https://github.com/joshlove007/SHIP/blob/main/docs/linux-broker.md#the-activity-log)): sign-ins, resets, console changes, settings changes. Filter
by date, part of SHIP, outcome, who did it or what it was about, and export CSV. Each object's **History** tab shows the
same for that object. Every search here is recorded too.

![The Activity page](images/admin-activity.png)

### Reports

Who has set up which recovery methods (by OU or group), how SHIP was used lately, passwords expiring soon and stale
accounts. Each report counts only what you can see, and downloads as CSV.

## Manage

- **Family**: kids' accounts, parents and schedules. See [Family accounts](Family-Accounts.md).
- **Import**: create users or change users, groups, computers and contacts from a CSV, after a preview. New users follow
  the New user wizard's rules and templates; generated passwords are shown once.
- **Stale accounts**: users and computers nobody has used for a long time, never used, or expired, to disable, move,
  note or delete (delete only with the AD Recycle Bin on). **Settings › Stale account cleanup** can run it on a schedule
  that only reports by default.

  ![Stale accounts](images/admin-stale.png)

- **Deleted**: the AD Recycle Bin. Restore deleted users, groups and OUs (with what was inside), into their old place or
  elsewhere. It explains how to turn the Recycle Bin on when it's off; SHIP never turns it on itself.
- **Password policies**: the domain's policy and every fine-grained password policy (PSO), decoded, to create, edit,
  delete and apply to users and groups.

  ![Password policies](images/admin-password-policies.png)

## Phones

The console works on a phone: the menu folds into an **Admin menu** button, and a user's page keeps its actions and the
lockout card at the top.

## Changing your own account

By default the console won't change your own account's Account, Organization and All attributes tabs, so you can't lock
yourself out. **Settings › Directory admin › Let admins change their own account** turns that on, with guards that are
always on (you can't disable yourself, leave the admin group, or take away your own sign-in).
