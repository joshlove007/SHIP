# Connect an app

Many home apps sign people in with LDAP: Jellyfin, Nextcloud, Gitea, Portainer and more. They need a directory account to
look people up with. **Connect an app** makes that account with one click, shows what to type into the app, and shows the
password once.

Open it from the admin menu (**People and apps, Connect an app** in Home mode) or at `/admin/apps/connect`. The address
stays the same, so other apps can link to it. It needs the SHIP broker (it makes the account as you, so your own rights and
recent sign-in apply), and you must be a SHIP admin.

## Make the account

1. Type the app's name, or pick Jellyfin, Nextcloud, Gitea or Portainer.
2. Open **Server details the app should use** only if the guess is wrong. SHIP guesses the directory server's name from the
   broker. Change it to the name your apps can reach (the NAS's name, say). LDAPS on port 636 is the default; switch it off
   to get StartTLS on port 389.
3. Press **Create read-only account**. SHIP asks for a recent sign-in if yours is old.

SHIP makes, if they aren't there yet, an OU called **SHIP Apps** and a group called **SHIP App Readers** in it. Each app
gets a plain user in that OU (for Jellyfin, `app-jellyfin`, shown as "App: Jellyfin"), a member of the group, with a random
32 character password that never expires. The account can read the directory like any user and change nothing. Everything
SHIP made for apps sits in one OU, so it is easy to see, and to remove.

## Copy the password now

The page shows the password **once**. SHIP does not keep it and does not write it to any log, and it removes it from the
page after five minutes. If you lose it, open the account (the link on the page, or People) and set a new one, then update
the app.

## What to type

Below the password the page lists every setting an LDAP app asks for, each with a copy button:

| Setting | What it is |
|---|---|
| Server and port | The directory, LDAPS on 636 by default |
| Base DN | Where the app searches, the top of your domain |
| Bind DN | The new account |
| User filter | Enabled people only (no disabled accounts, no computers) |
| Group filter | All groups |
| User name attribute | `sAMAccountName`, what people type to sign in |

It also has a recipe for each of Jellyfin, Nextcloud, Gitea and Portainer, naming where in the app each value goes. Other
apps ask for the same things under similar names.

The app must trust the directory's certificate for LDAPS. With the built-in directory that is the certificate its guide
tells you to trust; with your own AD it is your domain's.

## Apps that can use Sign in with SHIP instead

If the app speaks **OpenID Connect** (Grafana, Portainer, Immich, many more), skip all of this: nobody has to hand out a
password, and people sign in with SHIP's own page, including its second factor. Set that up under **Settings, Apps (sign in
with SHIP)**. See [Sign in with SHIP](https://github.com/joshlove007/SHIP/blob/main/docs/oidc-provider.md).

## Good to know

- **SHIP refuses these accounts everywhere**: signing in with the password or with Microsoft, "Sign in with SHIP", changing the
  password in SHIP and password recovery all behave as if the account didn't exist. That covers an account inside the OU SHIP
  made and any member of the group it made. The broker remembers both by their objectGUID, so renaming them (with another tool)
  changes nothing, and another OU or group with the same name has no effect. The account can still bind over LDAP, which is its job.
- **No people in SHIP App Readers.** Because members can't sign in to SHIP, SHIP only lets what's in the **SHIP Apps** OU join that
  group, never your own account, and won't let you move yourself into that OU. SHIP also won't rename or move the OU or the group.
  Changes made outside SHIP (ADUC, PowerShell) aren't checked.
- **SHIP only uses an OU and group it made.** If there's already an OU called **SHIP Apps** that SHIP didn't make, rename or delete
  it first. If the one SHIP made is deleted, SHIP makes a new one the next time you connect an app, and tells you.
- **Replacing the broker, or switching to direct LDAP?** Copy the `AppAccounts` section of `policy.json` to the new one, or the app
  accounts can sign in to SHIP again. The admin console warns you when that has happened.
- **SHIP can't stop it logging on to a Windows PC.** On a domain with joined PCs, add **SHIP App Readers** to the policy settings
  *Deny log on locally* and *Deny log on through Remote Desktop Services* for those PCs (Group Policy, Computer Configuration,
  Windows Settings, Security Settings, Local Policies, User Rights Assignment). With the directory for apps no PC joins, so there is
  nothing to do. Don't apply *Deny access to this computer from the network* to a domain controller, and don't restrict the
  account's "Log On To" list or logon hours: Active Directory can enforce those for an LDAP bind too (a failed bind, error 52e
  with data 531 or 530), which would break the app. SHIP leaves them alone, because we can't test them on your directory for you.
  If you want to try on Samba, set it on a spare account first and check `ldapwhoami -x -H ldaps://server -D "<bind DN>" -w ...`
  still answers.
- To stop an app reading the directory, disable or delete its account in **SHIP Apps**.
- Direct LDAP installs (no broker) don't have this page, because making an OU and a group needs the broker.
