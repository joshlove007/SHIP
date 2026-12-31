<p align="center">
  <img src="images/ship-mark.png" alt="SHIP" width="96">
</p>

# Welcome to the SHIP wiki

**SHIP (Self-Hosted Identity Portal)** is a web portal for Active Directory. People reset a forgotten password, change
it and keep their profile up to date; parents look after their kids' accounts; the helpdesk helps callers after checking
who they are; and admins get what they use **Active Directory Users and Computers** for, in the browser. It replaces
[PWM](https://github.com/pwm-project/pwm) and [LDAP Account Manager](https://github.com/LDAPAccountManager/lam) for
homelabs, families and small businesses.

What makes SHIP different is **where the power lives**: the web container holds no credential that can change your
directory. A small broker service on a domain controller checks proof from the person asking and does the work as them.
[How SHIP works](How-SHIP-Works.md) explains it in a few minutes.

![Home in SHIP, with app tiles](images/home.png)

> **Status:** SHIP 1.0.0 is released. These pages are published from [`docs/wiki`](https://github.com/joshlove007/SHIP/tree/main/docs/wiki)
> in the repository, so fixes to them come in as pull requests.

## Start here

| If you want to... | Read |
|---|---|
| Install SHIP from scratch | [Installation](Installation.md) |
| Set SHIP up for a home or homelab | [Home and homelab mode](Home-Mode.md) |
| Give Jellyfin, Nextcloud or another LDAP app a read-only account | [Connect an app](Connect-an-App.md) |
| Move a new version in | [Upgrading](Upgrading.md) |
| Let people sign in with their Microsoft account | [Sign in with Microsoft](Sign-in-with-Microsoft.md) |
| Let people reset a forgotten password, or create their own account | [Password recovery and registration](Password-Recovery-and-Registration.md) |
| Find your way around the admin console | [Admin console tour](Admin-Console-Tour.md) |
| Give a helpdesk group limited powers | [Helpdesk and delegation](Helpdesk-and-Delegation.md) |
| Set up kids' accounts and sign-in hours | [Family accounts](Family-Accounts.md) |
| Send codes to phones (ntfy, Gotify, Pushover, Telegram, Signal) | [Push channels](Push-Channels.md) |
| Change what SHIP's emails say | [Email templates](Email-Templates.md) |
| Watch SHIP with syslog, Prometheus and Grafana | [Monitoring](Monitoring.md) |
| Bring your PWM settings and users' answers along | [Migrating from PWM](Migrating-from-PWM.md) |
| Show SHIP as a tab in HomePort or another home portal | [Show SHIP inside HomePort](Show-SHIP-inside-HomePort.md) |
| Work out what went wrong | [Troubleshooting](Troubleshooting.md) |
| Get a quick answer | [FAQ](FAQ.md) |

## Reference

The wiki is for doing things step by step. The documents in the repository are the full reference, and the wiki links
to them instead of repeating them:

- [architecture.md](https://github.com/joshlove007/SHIP/blob/main/docs/architecture.md): how SHIP is built and why
- [deployment.md](https://github.com/joshlove007/SHIP/blob/main/docs/deployment.md): every container setting, metrics and extra host names
- [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md): installing the broker, every policy setting and every event ID
- [entra.md](https://github.com/joshlove007/SHIP/blob/main/docs/entra.md): Sign in with Microsoft in depth
- [ldap.md](https://github.com/joshlove007/SHIP/blob/main/docs/ldap.md): direct LDAP mode for Samba AD, OpenLDAP or no broker

## Reporting security issues

Please use [private vulnerability reporting](https://github.com/joshlove007/SHIP/security/advisories/new), never a
public issue. See [SECURITY.md](https://github.com/joshlove007/SHIP/blob/main/SECURITY.md).
