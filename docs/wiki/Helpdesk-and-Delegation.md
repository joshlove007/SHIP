# Helpdesk and delegation

The **helpdesk** lets a group of people help callers (reset a password, unlock an account, clear security questions,
reset an authenticator app) without being admins, and only after **checking the caller is who they say**. It replaces
PWM's helpdesk.

Every helpdesk action runs **as the helpdesk user** (S4U), so Active Directory decides what they may do; SHIP's settings
only narrow it. That's why setting it up has two halves: give the group the rights in AD with **Delegate control**, then
turn the helpdesk on in Settings.

## 1. Make a helpdesk group

Create a security group in AD, for example `Helpdesk`, and add the people who'll answer calls. Keep them out of the admin
group: the helpdesk never acts on admins, protected accounts or other helpdesk members.

## 2. Delegate the rights with Delegate control

SHIP's **Delegate control** is its version of ADUC's Delegation of Control wizard, with a **Helpdesk** preset that grants
exactly what SHIP's helpdesk does, and nothing more.

1. In the admin console, **Browse** to the OU with the users the helpdesk should help (for example `OU=Staff`).
2. Open the OU, then **Delegate control…**.
3. **Add users or groups**: pick your helpdesk group.
4. Under **What they can do**, tick **Helpdesk**. It follows your helpdesk settings as they are now: Reset Password and
   `pwdLastSet` for resets, `lockoutTime` for unlocking, reading the account and the profile fields shown, and writing the
   security answers or authenticator attribute only when SHIP keeps them there.
5. Review the exact permission entries it will add, confirm any warnings, and apply (it asks for a recent sign-in).
6. Repeat for each OU the helpdesk covers.

![Delegate control on an OU](images/admin-delegate-control.png)

The OU's **Permissions** tab shows the result, highlights risky entries, lets you **Check effective access** for a user,
and lists what was delegated so you can take it back.

![The Permissions tab](images/admin-permissions.png)

Delegate control offers the common tasks too (reset passwords, unlock accounts, manage users or groups, join computers,
read LAPS passwords and BitLocker keys) and custom permissions. It never works on the domain root, Domain Controllers,
AdminSDHolder or an OU with something critical inside, and never gives rights on secrets except through the LAPS and
BitLocker tasks you pick on purpose.

## 3. Turn on the helpdesk

**Settings › Helpdesk**:

1. **Turn on the helpdesk.**
2. **Helpdesk groups**: your helpdesk group.
3. **OUs the helpdesk helps**: the same OUs you delegated on.
4. What they may do: **Reset passwords**, **Unlock accounts**, **Clear security questions**, **Reset authenticator apps and passkeys**.
5. How callers are checked: **Code sent to their recovery email**, **Code from their authenticator app**, **Their
   security questions**, and which check each action needs (**Before a password reset**, **Before an unlock**, and so on).
6. How passwords are reset: **Set-password links** (recommended: the user picks their own password and the helpdesk
   never knows it), **Generated passwords** and **Typed passwords**, and **Always make them change it at next sign-in**.
7. Save.

![Helpdesk in Settings](images/settings-helpdesk.png)

Set-password links point at the portal's address under **Settings › Notifications** (**Portal address**), so set that
first.

## Using it

Members of the helpdesk group see **Helpdesk** in the top bar.

1. Search for the caller by name, username or email.

   ![Helpdesk search](images/helpdesk-search.png)

2. **Step 1: Check it's them.** For example **Send a code**: SHIP emails a code to their recovery address and the
   caller reads it out. (They read codes or answers to you, never the other way round.) A passed check counts for 10
   minutes, for you and that caller only.
3. **Step 2: Help with sign-in.** Reset the password (or send a link), unlock the account, clear their questions or reset
   their authenticator.

   ![Helping a locked-out caller after checking it's them](images/helpdesk-user.png)

When the caller can't get mail, **Show a link or QR code here** gives you a one-time link to hand over instead. They
choose their own password with it, then set up an authenticator app. It's offered only where generated passwords are
also allowed, since whoever sees the link can set the password.

Admins have the same thing on a user's page and after creating a user: **Invite link** (24 hours, single use). See
[broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#invite-links).

The user gets a security notice naming the helpdesk user for every change (never the password), and every action is in
the DC's event log with the check that was used (events 7560 to 7582).

## Good to know

- The helpdesk works only from **Admin access** networks when those are set, like the console. Set-password links work
  from anywhere.
- Limits per helpdesk user: **Actions per hour** and **Caller checks per hour** (30 each by default).
- In direct LDAP mode nothing runs as the helpdesk user, so the helpdesk is off unless **Allow in direct LDAP mode** is
  on, and then it acts only on accounts in `DirectLdap:AdminOus`.
- Every setting: [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#helpdesk-helping-callers). Delegation in depth:
  [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#admindelegation-permissions-and-delegate-control).
