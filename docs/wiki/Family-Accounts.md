# Family accounts

For a household: kids' accounts in their own OUs, linked to their parents, with sign-in hours from named schedules.
Admins manage them on the console's **Family** page; parents get **My family** for their own kids.

Everything a parent does runs **as the parent** (S4U), so Active Directory decides with the rights you delegate. Family
accounts need the broker (they aren't offered in direct LDAP mode).

## 1. Prepare the directory

1. Create an OU for the kids, for example `OU=Kids,DC=example,DC=com`. Keep parents' and admins' accounts out of it.
2. Create a group for the parents, for example `Parents`, and add them.

## 2. Turn it on

**Settings › Family accounts**:

1. **Turn on family accounts.**
2. **Kids' OUs**: the OU from step 1 (sub-OUs included).
3. **Parent link**: **Manager** (one parent, the `manager` attribute) or **Secretary** (the `secretary` attribute, which
   holds several, so both parents).
4. **Parents can manage their kids**: on, to give parents My family.
5. **Template for new kids** (optional): a user template from **Object templates**, for the New kid form.
6. **Schedules**: the named windows you'll pick from, such as *School nights* (Sun-Thu, 07:00 to 21:00) and *Weekends*
   (Fri, Sat, 08:00 to 22:00), and the **Time zone** they're in.
7. **Allow bedtime** (optional, see below).
8. Save.

![Family accounts in Settings](images/settings-family.png)

## 3. Give the parents the rights

Delegate control only offers the **Family** preset once family accounts are on, so do this after step 2.

1. In the console, **Browse** to the kids' OU and open **Delegate control…**.
2. Add the `Parents` group and tick the **Family** preset. It grants exactly what My family does: Reset Password,
   reading and writing `logonHours` and `userAccountControl`, and reading `lastLogonTimestamp` and `lockoutTime`.
3. Review the entries it adds and apply.

## 4. The Family page

**Admin › Manage › Family** shows the setup and every kid with their parents, sign-in hours and last sign-in.

![The console's Family page](images/admin-family.png)

- **New kid** creates an account from the template, suggests a username (`emma.lovelace`) and sets the parent.
- **Kids' password policy**: SHIP offers to create a fine-grained password policy called `Kids` (for example a minimum
  length of 8 without complexity), so kids can use simple passphrases while everyone else keeps the domain's rules.
- **Hours** picks schedules or custom hours for a kid, written to `logonHours`. SHIP rewrites them when daylight saving
  time shifts the hours AD keeps in UTC.
- **Parents** and **Remove parents** change who a kid's parents are.
- **Pause** disables a kid's account until someone unpauses it.

## 5. My family, for parents

Parents see **My family** on Home. For each of their kids:

- **Last sign-in** and their sign-in hours.
- **Set a new password**, with a passphrase suggestion such as `Otter-Lamp-Brick-Kite-47` and the kid's own password
  rules as a checklist (no "must change": kids get one they can remember). This needs a recent sign-in.
- **Pause** and unpause the account.
- **More time** (for kids whose hours SHIP manages): "30 more minutes" or "until 22:00 tonight", up to **Longest
  extension** (3 hours by default). SHIP takes it back on time, as the parent who gave it.

![My family](images/my-family.png)

A parent only ever sees the kids who name them, inside the kids' OUs. Protected, admin and helpdesk accounts are never
treated as kids.

## Bedtime

Many apps (most that sign in over LDAP) ignore `logonHours`. With **Allow bedtime** on, an admin can turn on bedtime for
a kid: the broker then **disables** the account when their hours end and **enables** it again when they start. This is the
one part of family accounts that uses the broker's own rights, and SHIP narrows it to exactly that: only the disabled
flag, only accounts inside the kids' OUs that pass every check, and it only re-enables accounts bedtime disabled itself.

## Good to know

- The scheduler checks every minute. What it has to remember (hours to take back, pauses, bedtime) is in `family.json`
  in the broker's data folder; if that can't be read, family changes stop (event 7662) rather than forget something.
- Hours changed in ADUC are left alone until an admin applies them again in SHIP (event 7667).
- Every change is event 7660 on the DC; refusals are 7661. Every setting: [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#family-kids-accounts).
