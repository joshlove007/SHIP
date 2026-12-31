# Direct LDAP mode

SHIP's normal setup puts a small broker service on a domain controller, so the web container holds no directory password
([architecture.md](architecture.md)). Direct LDAP mode is the alternative for when that isn't possible:

- you run **Samba AD** or **OpenLDAP**, where there's no Windows to install the broker on, or
- you can't or won't install a service on your domain controllers.

**Prefer a broker even on Samba or OpenLDAP?** The [Linux broker](linux-broker.md) runs this same code next to the directory and pairs with the portal like the Windows broker, so the portal holds no directory credential.

In this mode the portal runs the same broker logic (Ship.Broker.Core, the code that decides who may do what) inside the
container, and talks to the directory over LDAPS or StartTLS with a service account. Almost every page and feature works
the same way ([what works differently](#what-works-differently)); what changes is whose rights the directory sees.

## What it costs

**The container holds a directory credential.** Anyone who takes over the container, reads its secrets or its memory can
do whatever the service account can. That is exactly what the broker design avoids, so:

- Give the service account **only the rights SHIP needs**, delegated on the OUs you actually use (the tables below). Never
  make it a Domain Admin or an OpenLDAP `rootdn`. SHIP never treats the service account as one of its users (no sign-in,
  recovery, profile, people or admin entry): it recognizes it by its DN in canonical form, however it's escaped or
  spaced (`CN=svc\2Cship` and `cn=svc\,ship` are the same), and by the objectGUID (entryUUID) and SID it reads from
  the account's own entry after binding.
- **Nothing runs as the signed-in person.** The broker uses Windows S4U to act as each user, so Active Directory's own
  permissions decide what they can do. LDAP has no such thing, so here every read and write uses the service account,
  and SHIP's policy is what limits it:
  - Profile changes only write attributes in `Profile:BrokerWritableAttributes`, and only on the signed-in user's own entry.
  - Security answers are written by the service account, only to the user's own entry.
  - The admin console can only **change** accounts in `DirectLdap:AdminOus` (none by default, so it starts read-only).
    Being in the admin group still decides who may use it at all.
  - People search and the console's lists show what the service account can read, narrowed by the People policy (search
    bases, excluded groups and OUs, the fields shown), not by each person's own read rights.
- **Sign-in binds as the user** with the password they typed, so lockout, disabled accounts and password expiry are the
  directory's own. Sign in with Microsoft and existing sessions don't bind as the user, so SHIP reads those attributes
  with the service account and treats one it can't read as the strict value: an Active Directory or Samba account whose
  `userAccountControl` can't be read counts as disabled, Sign in with Microsoft is refused (event 1108) unless
  `msDS-User-Account-Control-Computed`, `userAccountControl`, `accountExpires` and `pwdLastSet` can all be read, and an
  `adminCount` that isn't 0 or missing counts as protected. (OpenLDAP's ppolicy `pwdAccountLockedTime` can't be told
  apart from "not locked" when the service account may not read it, so let it.) There is no Kerberos, no S4U and no gMSA, and SHIP's events go to the container log instead of the
  Windows event log.
- **Protected accounts:** besides Active Directory's `adminCount` and built-in admin groups, members of the admin group and
  of `DirectLdap:ProtectedGroups` count as protected: forgotten-password recovery leaves them out unless a recovery profile
  names them and allows it, and admin changes to them need a recent sign-in. OpenLDAP has no `adminCount`, so name your
  administrators' group there. If a group named there can't be found, every account counts as protected until it can.
  The same goes for one account whose groups can't all be read: in OpenLDAP SHIP follows nesting up to 10 levels and
  2000 groups, and past that (or past 2000 groups from Active Directory's in-chain search) the account's membership counts
  as unknown (event 3212): it counts as protected, isn't an admin, and no recovery profile or `AllowedGroups` matches it.
  OpenLDAP `uniqueMember` values may carry a unique identifier (`uid=ann,dc=example,dc=com#'0101'B`), which a search
  for the bare DN doesn't find, so SHIP reads every group's `uniqueMember` values (paged, however many groups there
  are, keeping only those with a `#`) and matches those on the DN part. It rereads them at most once a minute, one
  read at a time however many requests are waiting, while plain memberships are always searched live. A value it
  can't read (not a DN, or a malformed identifier) only matters for an account it could name, one whose DN it starts
  with: that account's membership counts as unknown the same way (event 3213). If a read finds more than 1,000,000
  `uniqueMember` values in all, or takes more than 2 minutes, everyone's membership counts as unknown until a later
  read succeeds (event 3213). An account is also in the posixGroup whose `gidNumber` is its own (its POSIX primary
  group, which no `memberUid` names), and in every group that one is nested in, for protected groups, recovery profiles,
  `AllowedGroups` and `People:ExcludeGroups` alike; a `gidNumber` that isn't a number, a `posixAccount` without a
  readable `gidNumber`, an account whose `objectClass` can't be read, or (without `tokenGroups`) a group whose
  `objectSid` can't be read makes the account's membership unknown (event 3214), and an excluded posixGroup without a single numeric `gidNumber` refuses people search. A
  posixGroup's `memberUid` may name any of an account's `uid` values, so all of them
  count (up to 20; an account with more has unknown membership, event 3214). Without `tokenGroups`, Active Directory's
  in-chain search doesn't include the primary group, so SHIP finds it by its SID and adds it and every group it's
  nested in; if it can't be found, or the account's `primaryGroupID` can't be read (every account has one), the account's
  membership is unknown (event 3214).

If you can install the broker, prefer it.

## What works differently

- **With the [Linux broker](linux-broker.md) over Active Directory or Samba, the admin console also offers groups, OUs and the tree**
  (users, groups, Browse and Activity), changing group membership and creating objects, all through the service account, so SHIP's policy
  limits it: objects are created, and groups and accounts changed, only inside `DirectLdap:AdminOus`, and the service account itself is never shown or changed. A group that is,
  or is nested in, one of `DirectLdap:ProtectedGroups` (or is nested in a group marked `adminCount=1`) keeps its members: change those with
  the directory's own tools. A new OU isn't protected from accidental deletion (that needs writing permissions), and "User must
  change password at next sign-in" works only where the service account can read the new account's permissions. The attribute editor,
  permissions, history, copy, rename, move, delete, queries, import, computers (also creating computer accounts) and stale accounts stay refused. In direct LDAP mode inside
  the portal, and over OpenLDAP, the console is users only, as below.
- **The admin console manages users only.** Groups, computers, OUs, the domain tree and the All attributes editor read and
  change things as the admin, through S4U, so Active Directory's own permissions decide what each admin sees and edits.
  Here the service account would decide instead, for any attribute of any object, so they aren't offered: the console
  hides them, and the in-process broker refuses them (event 7104). A user's page lists their groups without changes. Copying
  users and renaming, moving and deleting objects build on the same pages and aren't offered either, nor are a user's sign-ins
  on every DC and the lockout search, which need the broker on a DC.
- **No History tab.** Attribute history is Active Directory's replication metadata, which SHIP reads as the admin through
  the broker, so user pages have no History tab and the in-process broker refuses it (event 7503).
- **The activity log is a file, not the Windows event log.** The Activity page reads `/config/activity/`: SHIP's events,
  appended only, each line holding the hash of the one before, in eight files of 8 MB at most. SHIP checks the chain when
  direct LDAP starts (events 7506 to 7510; see [the Linux broker](linux-broker.md#the-activity-log) for what that does and
  doesn't prove). Whoever can write `/config` can rewrite the log, so forward it to a syslog server if that matters.
- <a id="authenticator-apps"></a>**Authenticator apps** work, kept in SHIP's own encrypted files: one per user in
  `/config/keys/authenticators/`, each secret encrypted with `/config/keys/authenticator-key.bin` (created on first use).
  If `/config/keys` is lost, accounts listed in `/config/authenticators.json` are refused at sign-in until an admin resets
  them (see [where it's kept](broker.md#authenticator-authenticator-apps)).
  Keeping them in an attribute (`Authenticator:Storage` `DirectoryAttribute`, such as PWM's `pwmOtpSecret`) is refused:
  SHIP must be sure users can't write that attribute themselves, which the broker checks as the user and direct LDAP
  can't. Settings won't save it, and a `policy.json` edited to use it anyway makes sign-ins that need a code fail rather
  than trust the attribute. Authenticators set up in PWM don't carry over, so people set them up again. An admin can
  reset someone's authenticator only in `DirectLdap:AdminOus`, like the console's other changes.
- **Confirming a new recovery email** with a code works as with a broker; the address is then written by the service
  account, so `otherMailbox` (or `DirectLdap:RecoveryEmailAttribute`) has to be in `Profile:BrokerWritableAttributes`.

## Setting it up

### 1. The service account's password

The password only ever comes from a file. Not from a setting, an environment variable's value or the setup page, and SHIP
never writes it anywhere. Use a Docker secret:

```yaml
services:
  ship:
    image: joshlove007/ship:latest
    ports:
      - "8091:8080"   # website, behind the reverse proxy (no channel port needed in this mode)
    volumes:
      - ./config:/config
      - ./ldap-ca.pem:/config/ldap-ca.pem:ro   # only for a private CA
    environment:
      - Ship__Broker__ChannelPort=0   # no broker connects in this mode
    secrets:
      - ship_ldap_bind_password
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

secrets:
  ship_ldap_bind_password:
    file: ./secrets/ship_ldap_bind_password.txt   # chmod 600; one line
```

SHIP reads `/run/secrets/ship_ldap_bind_password`. To use another file, set `SHIP_LDAP_BIND_PASSWORD_FILE` to its path.
A trailing line break is ignored; an empty file, one with more than one line, or one larger than 1 KB is refused. The file
is read for every new connection, so a changed password applies without a restart.

### 2. The connection

Either open `/setup`, enter the setup code from the container log, choose **Direct LDAP** and fill in the form (**Test
connection** checks everything first; **Use direct LDAP** saves it to `/config/ldap.json` and switches over at once), or
set it in the environment, which takes precedence and can't be changed from the website:

| Setting | Default | Meaning |
|---|---|---|
| `Ship__Ldap__Flavor` | `ActiveDirectory` | `ActiveDirectory`, `Samba` or `OpenLdap` |
| `Ship__Ldap__Server` | none | The server's DNS name as its certificate names it (an IP address only if the certificate lists it) |
| `Ship__Ldap__Security` | `Ldaps` | `Ldaps` (TLS from the start) or `StartTls`. There is no unencrypted option |
| `Ship__Ldap__Port` | 636 for LDAPS, 389 for StartTLS | |
| `Ship__Ldap__BaseDn` | none | Where users, groups and OUs are, for example `DC=example,DC=com` |
| `Ship__Ldap__BindDn` | none | The service account's distinguished name |
| `Ship__Ldap__CaCertificateFile` | none | A PEM file with the CA that issued the server's certificate. When set, only that CA is trusted |
| `Ship__Ldap__PasswordPolicyDn` | none | OpenLDAP: the ppolicy entry with the default policy (the overlay's default can't be read over LDAP). It drives the change-password checklist and expiry: SHIP uses a user's own `pwdPolicySubentry` first, then this. If neither can be read (or its `pwdMaxAge` isn't a number, or a user's `pwdChangedTime` is there but isn't a time), password expiry is unknown, and Sign in with Microsoft is refused (event 1108) since no password is checked there; so is an account outside ppolicy's `pwdStartTime`/`pwdEndTime`, or with one that can't be read; for a server whose passwords don't expire, name a `pwdPolicy` entry without `pwdMaxAge` |

Settings are read strictly: an unknown name (a password above all), a choice written as a number, or anything that isn't a
host name or a DN stops direct LDAP from starting (event 3202) rather than being guessed at. Setup stays closed while
settings are there, usable or not; fix them and restart.

The setup page can also name the **admin group**. If there's no `/config/policy.json` yet, SHIP creates one with
`Admin:Group` set, so its members can sign in and open Settings to configure the rest.

### 3. Certificates

The server's certificate must name the server you entered and chain to a trusted root: the container's own (public CAs),
or only the CA in `CaCertificateFile` when that's set. Revocation isn't checked for a private CA, since its lists are
usually out of the container's reach. A certificate that fails is refused (event 3203 says why) and nothing is sent,
not even the bind. There's no way to turn the check off.

- **Active Directory:** DCs serve LDAPS once they have a certificate with the Server Authentication purpose (an AD CS
  "Domain Controller Authentication" or "Kerberos Authentication" certificate). Export your CA's root as PEM for
  `CaCertificateFile`.
- **Samba:** Samba generates a self-signed CA when TLS is enabled (`tls enabled = yes`); use its `ca.pem`
  (usually `/var/lib/samba/private/tls/ca.pem`), or configure your own certificate with `tls certfile`.
- **OpenLDAP:** set `olcTLSCertificateFile` and `olcTLSCertificateKeyFile` (and `ldaps:///` in `SLAPD_SERVICES`, or use
  StartTLS).

## Rights for the service account

Grant only what the features you turn on need.

### Active Directory and Samba

| For | Rights |
|---|---|
| Everything | Read on users, groups and OUs under the base DN (Authenticated Users usually has it) |
| Group checks (admin group, recovery profiles, protected groups, Entra `AllowedGroups`) | Optional: membership of **Windows Authorization Access Group**, so it can read `tokenGroups`. Without it SHIP asks for nested groups with an in-chain search instead |
| Forgotten passwords | **Reset password**, and write `lockoutTime`, on user objects in the recovery OUs |
| Admin console changes | **Reset password**, write `lockoutTime` and `userAccountControl`, on user objects in `DirectLdap:AdminOus`. A reset can't require a change at next sign-in against Active Directory in this mode: whether the user may change their password is in permissions direct LDAP can't read as the admin, so SHIP refuses rather than risk a user who can't sign in |
| Profile editing | Write the attributes in `Profile:BrokerWritableAttributes` (for example `mobile`, `otherMailbox`, `jpegPhoto`, `thumbnailPhoto`) on user objects |
| Security questions (stored in the directory) | Write the answers attribute (`pwmResponseSet` by default) on user objects |
| Self-registration | **Create user objects** in the registration OU, plus reset password and write `userAccountControl` there |

Changing your own password uses the change form of `unicodePwd` (old value removed, new one added), which needs only the
**Change password** right every user has on their own account by default.

### OpenLDAP

Users are `inetOrgPerson` entries, the login name is `uid` and the sign-in name is `mail`; groups are `groupOfNames`,
`groupOfUniqueNames` or `posixGroup`. Some features need overlays:

- **ppolicy** for lockout, disabling accounts (SHIP uses ppolicy's permanent lock, `pwdAccountLockedTime: 000001010000Z`),
  "must change at next sign-in" (`pwdReset`), password expiry and self-registration (new accounts start locked). SHIP
  sends the password policy control with every user's bind: a bind that only worked on a grace login after the
  password expired (`pwdGraceAuthNLimit`, `pwdGraceExpiry`), or that must change the password first, goes to the change
  page instead of signing in, as does a password older than its policy's `pwdMaxAge` (from `pwdChangedTime`). Checking
  the password and then changing it each bind once, so allow at least two grace logins. When the sign-in took the last
  one, or none were left, the password can't be used to change it any more: the sign-in page says so and points to
  "Forgot password" (or an administrator), with no session, and the right password doesn't count as a failed attempt.
- **memberOf** for people search's "hide members of these groups".

| For | Rights (slapd ACLs) |
|---|---|
| Everything | `read` on the user, group and OU entries under the base DN, including `entryUUID`, and on the ppolicy entries and users' `pwdChangedTime` (a password without one never expires, as in ppolicy, and LDAP can't tell a missing value from one the service account may not read, so this right matters), `pwdReset`, `pwdPolicySubentry`, `pwdStartTime`, `pwdEndTime`, `gidNumber` and `objectClass` |
| Forgotten passwords and admin resets | `write` on `userPassword` (the Password Modify operation) for the accounts concerned |
| Admin unlock, enable, disable, must change | `manage` on `pwdAccountLockedTime` and `pwdReset` |
| Profile editing, security questions | `write` on those attributes |
| Self-registration | `write` on the registration OU's `children` and `entry`, plus the above for the new entries |

OpenLDAP has no recovery email attribute in `inetOrgPerson`; set `DirectLdap:RecoveryEmailAttribute` to one your schema has
to use email codes. Accounts get a stand-in SID made from their `entryUUID`, so sessions and the admin console can name
them; Sign in with Microsoft can only match them by user principal name (`mail`).

## The DirectLdap policy section

In this mode the policy lives in `/config/policy.json` (same format as the broker's, edited the same way in Settings).
It gains a **Direct LDAP** section; [broker.md](broker.md#directldap-direct-ldap-mode-only) lists its settings.

The SMTP password set in Settings is kept in `/config/keys/mail-password.bin`, encrypted with the portal's data protection
keys and bound to the mail server, as on a DC; the security answer key is `/config/keys/answer-pepper.bin`, and the
authenticator key and files are `/config/keys/authenticator-key.bin` and `/config/keys/authenticators/`. With
`SecurityQuestions:Storage` set to `BrokerFiles`, each user's answers are a file in `/config/keys/responses/`, encrypted
with the portal's data protection keys around SHIP's peppered answer hashes, as the broker keeps them in its data folder on a
DC; an admin can clear them only in `DirectLdap:AdminOus`. Which password expiry reminders went out is in
`/config/keys/reminders.json`, and the portal sends notices and reminders in the background as the broker does on a DC. The key session tickets are signed with is `/config/keys/ticket-key.bin` (`Sessions:PersistentKey`, see [broker.md](broker.md#sessions-the-session-ticket-key)), so restarting the container or setting up direct LDAP again doesn't sign anyone out; to sign everyone out, delete it: the portal makes a new one within a few seconds (event 5230). Which Forgot password reset tokens and registration email proofs were used is kept next to it (`reset-tokens-used.bin`, `registration-proofs-used.bin`), so those survive a restart too and still work once. All are readable only by the container's user, and Settings'
**Check the answer key** and **Check the authenticator key** say they're in the portal's key folder.

## Turning it off

In Settings, **Directory connection**, an admin with a recent sign-in can stop using direct LDAP: `ldap.json` is removed
and setup opens again, so you can pair a broker instead. The new setup code only goes to the container log, never to the
website: the password file is still mounted, and setup could send it to whatever server is entered there. For the same
reason, a setup code that was shown on the website (to the admin who unpaired a broker) can pair a broker but can't turn
on direct LDAP; restart the container for a code from the log. A pairing command made during setup stops working once
direct LDAP is chosen, and no broker can pair while direct LDAP is configured. For the same reason direct LDAP can't be
chosen while SHIP is installing a broker for you (**Install it for me**), and that option is refused once direct LDAP is
being set up. A setup page unlocked with an older setup code can't test or save direct LDAP settings: reload it and enter
the current code from the log. `policy.json` and the key files stay. If
the settings come from the environment, remove the `Ship__Ldap__…` variables and restart.

If a broker is paired (`/config/broker.json`) and direct LDAP settings are present too, SHIP keeps using the broker and
logs event 3202.

## Events

SHIP's events go to the container log (`docker logs ship`) with their IDs, the same ones the broker writes to the Windows
event log. Direct LDAP adds 3201 to 3211; [broker.md](broker.md#7-event-ids) lists them all.
