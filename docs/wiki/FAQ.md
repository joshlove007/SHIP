# FAQ

### Why not just encrypt the service account password?

Because the key has to be somewhere the app can read it. PWM, for example, stores its LDAP proxy password encrypted, but
the key is in the same configuration file. Anything a process can use without a person present, someone with root on
that machine can use too: they can read its memory, attach a debugger, or simply call the app's own API. SHIP removes the
powerful credential from the web host instead of hiding it. See [How SHIP works](How-SHIP-Works.md).

### Is there any secret in the container at all?

Yes, but none that can change your directory: the keys that protect cookies, the key that proves the portal to the
broker, and the certificate that redeems Microsoft sign-in codes. Someone who steals them can pretend to be the portal to
the broker, but every request still needs proof from a real person. In direct LDAP mode the container also holds the
service account's password; that's the trade-off of that mode.

### Does the broker need Domain Admin rights?

It runs as `LocalSystem` on the DC so it can act as signed-in people (S4U). Admin actions run with the admin's own
rights. The few things nobody is signed in for (forgotten passwords, registration, bedtime) use the broker's rights, and
SHIP's policy limits them to the OUs, attributes and accounts you allow.

### Can a forgotten password reset a Domain Admin's password?

Only if you say so: a recovery profile that names the admins' group and turns on **Allow protected accounts**, ideally
with two required methods (a code by email and security answers). Without such a profile, protected accounts can't use
recovery. The built-in Administrator, Guest and krbtgt accounts never can.

### Why can't I sign in as Administrator?

SHIP never signs in the domain's built-in Administrator (RID 500), Guest or krbtgt, with a password or with Microsoft.
The built-in Administrator is the classic password-spraying target, because it never locks out. Its password still works
for RSAT, WinRM and Remote Desktop; only SHIP refuses it.

With a password, the sign-in page says "That username and password didn't work", the same as for a wrong password, on
purpose: a public page that told these accounts apart would let anyone find out which accounts exist. The broker logs the
real reason, event 1002 "account may not use SHIP" (1102 for a Microsoft sign-in, which gets the usual "isn't linked"
answer). Sign in with a named admin account instead, a member of Domain Admins for the setup wizard and of SHIP's admin
group after that. If the built-in Administrator is your only domain admin, add a named account to Domain Admins first.

### Does SHIP work without Microsoft Entra ID?

Yes. People sign in with their AD password (and an authenticator app if you ask for one). Entra sign-in is optional.

### Does it work with Samba AD or OpenLDAP?

Yes, in direct LDAP mode, with a service account. Self-service works the same; the admin console manages users only
(groups, computers, OUs, the attribute editor, history and the activity log need the broker on a DC), and family
accounts and delegation aren't offered. See [ldap.md](https://github.com/joshlove007/SHIP/blob/main/docs/ldap.md#what-works-differently).

### Can one SHIP serve several domains?

No. One SHIP install has one broker and serves one domain. Accounts from other domains in a forest, or from trusted
domains, can't sign in and don't show in its pickers.

### Can other apps sign in with SHIP in direct LDAP mode?

No. "Sign in with SHIP" (OpenID Connect) needs a broker, which holds the signing keys and checks each person's proof.

### Is there push-to-approve?

No. A "push" in SHIP is a message sent to your phone through ntfy, Gotify, Pushover, Telegram or Signal: either a
one-time code you type in (to recover a password or confirm a destination) or a security notice. Nothing asks you to tap
Approve, and a pushed code isn't a second factor at sign-in.

### Do I need a domain controller on Windows Server 2025?

No particular version is required, but the broker is tested on Windows Server 2025. It needs Windows PowerShell 5.1
(built into Windows Server) or PowerShell 7 to install.

### Can I run more than one broker?

Not yet: one portal pairs with one broker. Several brokers for high availability are on the
[ideas list](https://github.com/joshlove007/SHIP/blob/main/docs/ideas.md).

### Can I embed SHIP in Organizr or another dashboard?

Yes. Set `Ship__Hosting__FrameAncestors__0=https://your-dashboard.example.com` on the container and that site may frame
SHIP.

### Can I install it on my phone?

Yes. SHIP is an installable web app: use **Install SHIP** in the account menu (or your browser's own install or "Add to
Home Screen"). It only caches SHIP's static files, never pages or anything about who's signed in.

### Why does the broker channel need its own port?

So it can never be reached through your public reverse proxy, and the website port can't be used to reach the broker.
Port 8443 only answers the broker, and only with a pinned certificate.

### How do I move SHIP to a new Docker host?

Copy the config folder (it holds the portal's keys and settings) to the new host and start the same image version
there, then point the reverse proxy at it. If the DC will reach the portal at a new address, pair the broker again: unpair
it under **Settings › Broker**, then run the new command from the setup page on the DC.

### How do I pair a different broker, or start over?

Sign in as an admin and use **Unpair** under **Settings › Broker**; the setup page then shows a fresh setup code. If the
broker can't be reached, delete `broker.json` from the portal's config folder and restart the container. To remove the
broker from a DC, see [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#4-uninstalling).

### Where do I report a security problem?

Privately, through [GitHub's vulnerability reporting](https://github.com/joshlove007/SHIP/security/advisories/new). See
[SECURITY.md](https://github.com/joshlove007/SHIP/blob/main/SECURITY.md).
