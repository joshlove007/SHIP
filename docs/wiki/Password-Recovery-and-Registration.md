# Password recovery and registration

Two things people can do without signing in: **reset a forgotten password** after proving who they are, and **create
their own account**. Both run with the broker's own rights (nobody is signed in to act as), so SHIP's policy is what
limits them: which OUs, which methods, and never built-in or protected accounts unless you say so.

The setup wizard covers the basics. This page goes further. Every setting is in [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#recovery-forgotten-passwords).

## How people prove who they are

| Method | What the user sets up | Needs |
|---|---|---|
| **Code by email** | A recovery email in My profile (confirmed with a code), or `otherMailbox` set by an admin | [Mail](Installation.md#7-the-setup-wizard) |
| **Code by push** | A push channel in My profile (ntfy, Gotify, Pushover, Telegram or Signal) | [Push channels](Push-Channels.md) |
| **Security questions** | Answers in My profile (PWM's answers keep working) | Security questions turned on |
| **Authenticator app** | An app in My profile (or set up while signing in), with recovery codes | Authenticator apps turned on |

Users see what they've set up, and what's still missing, in **My profile › Sign-in & recovery**:

![Sign-in & recovery in My profile](images/my-profile.png)

Each method is **Off**, **Optional** or **Required**. Required ones are always asked for; **Optional methods needed**
says how many optional ones count on top.

![Forgot password, after the username: the code by email, with the other methods offered](images/forgot-password.png)

## 1. Turn on the methods you want

1. **Settings › Mail**: set up mail and use **Send test email** (for email codes and notices).
2. **Settings › Security questions** (optional): turn on **Let users set up security questions**, check the list of
   **Questions** (add the ones you used in PWM), how many users answer, and whether to **Ask users to set them up after
   signing in**.

   ![Security questions in Settings](images/settings-security-questions.png)

3. **Settings › Authenticator app** (optional): turn on **Let users set up an authenticator app**.
4. **Settings › Push channels** (optional): see [Push channels](Push-Channels.md).

## 2. Turn on forgotten passwords

1. **Settings › Forgotten passwords**, turn on **Let users reset forgotten passwords**.
2. **Users in these OUs**: the OUs whose users may recover (sub-OUs included). Leave it empty for the whole domain.
3. Set each method for everyone (Code by email, Code by push notification, Security questions, Code from an
   authenticator app) and **Optional methods needed**.
4. **What they can do**: leave it on **Reset the password, or just unlock** so people who are only locked out can clear
   the lockout and keep their password. Keep **Unlock the account on reset** and **Tell the user after a reset or unlock**
   on (the owner gets an email after a reset,
   with a "Wasn't me" link, and the "account unlocked" notice after an unlock).
5. Save, then use **Check a user** with a username to see which profile applies to them and whether they have what it
   needs.

![Forgotten passwords in Settings](images/settings-recovery.png)

**Forgot your username?** on the sign-in page emails people their username when they type their recovery email. It's on
with recovery (turn off **Email forgotten usernames** to hide it).

## 3. Recovery profiles: different rules for different people

Profiles (**Recovery profiles** in the same section) give a group or OU its own methods, tried in order (the first that
matches wins). Common examples:

- **Kids**: security questions only, for an OU of kids' accounts without email.
- **Administrators**: a code by email **and** security answers, both required, with **Allow protected accounts** on.

Protected accounts (Domain Admins and the like, or `adminCount=1`) can **never** recover unless a profile names them by
group or OU **and** turns on **Allow protected accounts**. That's the point of the broker: an admin's password is reset
on the DC, so no domain admin credential has to sit in the portal. Give such a profile strong methods. The built-in
Administrator, Guest and krbtgt accounts never can.

## Ask people to set it up

Recovery only works for people who set it up beforehand. In the same section, turn on **Ask people to set this up when
they sign in** (for everyone, or per profile). After signing in, anyone who couldn't recover yet sees what's missing. They
can skip it a few times (**Times they can skip it**), and once a year they're asked whether it's still right. It's off
until you turn it on.

## What users see

1. **Forgot your password?** on the sign-in page, then their username.
2. A bot check runs in the browser (about a second of work, usually while they're still typing; no CAPTCHA service).
3. The first method their profile asks for: "Check your email", "Answer security questions", and so on. Links offer the
   other methods.
4. A new password, with the same live checklist as Change password.

Every username gets the same answer after the same time, whether or not the account exists or may recover, so the page
can't be used to find usernames. Wrong codes and answers are limited per account and per visitor.

## Registration: people create their own accounts

1. Create the OU new accounts should go in (or use the built-in `CN=Users`, fine for a family).
2. **Settings › Self-registration**:
   - turn on **Let people create accounts**;
   - **Create accounts in**: that OU;
   - **Sign-in domain**: the part after the `@` in new usernames, picked from your domain's UPN suffixes;
   - **Confirm the recovery email**: **Required** emails a code to the address they enter and creates the account only
     once it's entered (needs mail);
   - **Approve new accounts first**: new accounts stay disabled, described as *Pending approval (SHIP self-registration)*,
     until an admin approves them under **Directory admin › Pending accounts**. List addresses under **Tell these
     addresses when one is waiting** to get an email for each one. Approving turns the account on; declining keeps it off and marks it. Either way the person is emailed;
   - **New accounts per hour**: a limit for everyone together.

   ![Self-registration in Settings](images/settings-registration.png)

3. **Create an account** now shows on the sign-in page. People enter their name, recovery email and a password; SHIP
   makes the username (`first.last`, with a number if it's taken). New accounts are ordinary users and are never put in
   any group.

![Create an account](images/register.png)

## Password rules

**Settings › Password rules** adds rules on top of the domain's policy for every new password (changes, recovery,
registration and admin resets): a minimum length, no names or banned words (look-alikes included), no long runs, no
seasons with years, a minimum strength, and a **breached-password check** against Have I Been Pwned (only the first 5
characters of the password's SHA-1 hash leave the DC) or an offline copy. The checklist under every password field
shows them as people type.

These extra rules are **enforced only in SHIP**: Windows sign-in screens, ADUC and other directory tools don't apply
them, and by default an admin reset in SHIP is only warned. The directory's own password policy (on Active Directory,
the domain and fine-grained policies) is enforced by the directory wherever people change their password; an admin reset
in ADUC or PowerShell still has to meet length and complexity, but skips history and minimum age.

![Change password with the live checklist](images/change-password.png)

## When it doesn't work

| Symptom | Event on the DC | Usual cause |
|---|---|---|
| No code arrives | 6002 (why none was sent), 6003 (mail server refused) | No recovery email, outside **Users in these OUs**, a protected account without a profile, or mail problems |
| Security answers refused | 6102, 6110, 6108 | Wrong answers, answers paused after too many tries, or PWM answers in a format SHIP can't check (bcrypt, scrypt) |
| Recovery refused for a group's members | 6107 | A profile names a group that doesn't exist |
| Every new password refused | 1301 | The Password rules section can't be used; fix it in Settings |
| Registration doesn't show | 4007 | Registration is on but its OU or sign-in domain can't be used |

More in [Troubleshooting](Troubleshooting.md).
