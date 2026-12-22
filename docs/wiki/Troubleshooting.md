# Troubleshooting

Start with the logs:

- **Broker:** the DC's **Application** log, source **SHIP Broker**. Filter by source in Event Viewer, or use the
  console's **Activity** page. Every event has an ID; the table below has the common ones, and
  [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#7-event-ids) has them all.
- **Portal:** `docker logs ship`.
- **Settings:** a section that can't be used shows the problem at the top of its page.

## Setup and the broker

| Symptom | Look for | What to do |
|---|---|---|
| Setup asks for a code at home | | Through a proxy, SHIP needs the proxy in `TrustedProxyNetworks` and the host name you use in `Ship__Hosting__PublicUrl` or `Ship__Setup__TrustedHosts__0`. Or just use the code from `docker logs ship` ([Installation](Installation.md#4-the-first-visit-to-setup)) |
| "That code doesn't match" | | The code changes every restart: use the newest line in `docker logs ship` |
| No domain controller found | Portal event 3411 | Type your domain and choose **Find my domain controller**, or type the DC's name. The container needs DNS that knows your AD domain |
| Install it for me: WinRM over HTTPS isn't available | Portal event 3303 | Create an HTTPS listener on the DC ([broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#let-ship-install-it-for-you-winrm)), allow HTTP with encryption on a trusted network, or paste the command |
| Install it for me: the DC didn't accept the username and password | 3303 | Check the password, that the account is in Domain Admins, and the `DOMAIN\user` form. A domain that blocks incoming NTLM needs the pasted command |
| "install-broker.ps1 is not the one this SHIP portal expects" or a SHA-256 mismatch | | Nothing was installed. Try again; if it repeats, compare with the release's `SHA256SUMS` before installing anything |
| Couldn't download | | The DC can't reach github.com. Use the offline install ([broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#2-install-and-pair-the-broker)) |
| Installed and running, but never connects | 3004 (couldn't reach the portal) | Check the channel address (under *Where the domain controller reaches SHIP*) and that the DC can reach port 8443 on the Docker host |
| "Pairing failed: ... 403" | | The command was used, is older than 30 minutes, or a newer one was made. Make a new one |
| "The remote certificate is invalid" | | The address reaches something other than this portal. Check the host and port |
| An install folder was moved aside | 3106 | The old folder could be changed by someone other than SYSTEM and Administrators. Look at `SHIP Broker.untrusted-*`, then delete it |
| Broker disconnected | 2001 when it reconnects, 3004 while it can't | Is the service running? Can the DC reach the channel port? |

## Settings and policy

| Symptom | Look for | What to do |
|---|---|---|
| A feature stays off after editing `policy.json` by hand | 8003 | The edit can't be used, so the last good settings stay. The event says what's wrong |
| Everything refuses after the broker started | 3006 | `policy.json` couldn't be read at start (not valid JSON). Fix and save it; no restart needed |
| One feature refuses with an error | 2006 | A setting in that section can't be read or breaks its rules |
| Every new password is refused | 1301 | The Password rules section can't be used |
| The console says "only available from your network" | 7600 (refused), portal 7603 | You're outside **Admin access**, or the portal can't vouch for your address: set `TrustedProxyNetworks` to your proxy's exact address |
| Settings won't save Admin access | 7601 | The list leaves out your own address, or the portal has no explicit `TrustedProxyNetworks` |

## Sign-in

| Symptom | Look for | What to do |
|---|---|---|
| A sign-in is refused | 1002 (reason), 1004 (Windows refused: disabled, locked out, logon hours) | The person sees the same message whatever the reason; the event says which |
| The built-in Administrator gets "That username and password didn't work" with the right password | 1002 "account may not use SHIP" | By design: SHIP never signs in the built-in Administrator, Guest or krbtgt ([FAQ](FAQ.md#why-cant-i-sign-in-as-administrator)). Use a named admin account in Domain Admins or SHIP's admin group |
| Authenticator codes don't work | 1202 (reason), 1207 (paused), 1208 (stored authenticator can't be used) | Almost always the phone's clock (or the DC's). An admin can reset the authenticator on the user's page |
| Sign in with Microsoft fails | 1101 to 1107 | See [Sign in with Microsoft](Sign-in-with-Microsoft.md#when-it-doesnt-work) |
| Signed-in sessions end | 5200 (an admin signed them out), 5201 ("Wasn't me" link used) | 5201 is Critical: check that account |

## Recovery, mail and notifications

| Symptom | Look for | What to do |
|---|---|---|
| No code email | 6002 (why none was sent), 6003 (mail server refused) | Check the recovery email, the OUs and profiles, and **Send test email** |
| Confirming a new recovery email: no code | 5102 or 5112 (why), 5103 or 5113 (mail refused) | As above |
| Mail test fails with a certificate error | | The mail server's name must match its certificate, and the DC must trust its issuer |
| Mail test fails with a revocation error | | The DC can't download the CA's revocation list: allow outbound HTTP to the CA's CRL host |
| Mail stopped after changing the mail server | 8008 | The SMTP password is tied to the server it was entered for: enter it again |
| Security answers refused | 6102, 6110, 6108 | Wrong or paused answers, or PWM answers SHIP can't check (bcrypt, scrypt) |
| Recovery refused for a whole group | 6107 | A recovery profile names a group that doesn't exist |
| Registration missing from the sign-in page | 4007 | Its OU or sign-in domain can't be used |

## Family, helpdesk, monitoring

| Symptom | Look for | What to do |
|---|---|---|
| A parent's change is refused | 7661 | Not their kid, outside the kids' OUs, a protected account, or the parents' group lacks the Family preset ("Access denied") |
| Family changes and the scheduler stopped | 7662 | `family.json` in the broker's data folder can't be read. Repair it or restore it from a backup. Deleting it makes SHIP forget extra time to take back and accounts bedtime disabled, so check those kids' hours and accounts by hand if you must |
| A kid's hours aren't followed | 7667 | They were changed outside SHIP: apply them again on the Family page |
| Helpdesk refused | 7560 to 7581 | The check the action needs wasn't done, the account is protected, or AD's delegation refuses |
| Syslog server unreachable | 8301, 8302 (dropped), 8303 (back) | Check the server, port, protocol and certificate; **Send test event** shows the error |
| `/metrics` returns 404 | Portal 8311 | Metrics are on but not protected yet: set a token or networks ([Monitoring](Monitoring.md)) |
| Dates are a day off in the evening, or times look like UTC | Portal 3050 (the zone in use), 3051 (`TZ` not found) | Set `TZ` on the container to your zone, such as `TZ=America/Chicago`. Older images (0.1.0-beta.12 and before) had no time zone files and always used UTC: update |

## Still stuck?

Open a [bug report](https://github.com/joshlove007/SHIP/issues/new/choose) with the event IDs and log lines (leave out the
setup code and anything secret). Security problems go to [private reporting](https://github.com/joshlove007/SHIP/security/advisories/new)
instead.
