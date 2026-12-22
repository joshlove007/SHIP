# Integration contract

Contract version 1

What other apps (a home portal, a dashboard, an uptime monitor, a Prometheus server) may rely on when they work with SHIP.
SHIP works fully on its own: nothing here needs another app, and SHIP never calls one. Anything not listed here (other
pages, the broker channel, `/api` and internal endpoints, HTML, CSS classes, event IDs) can change in any release.

## Rules

- **Changes are additive.** A new release may add paths, metrics and label values; it doesn't remove or rename the ones
  below. The label names of a metric below don't change either: adding one would change every series in the family,
  so a metric that needs different labels is published under a new name, next to the old one.
- **Renames keep the old name for one release.** When something here has to be renamed, the old name keeps working (or
  keeps being published next to the new one) for one more release, and the release notes say so. Then the version
  line above goes up.
- Tests in `tests/Ship.Tests/IntegrationContractTests.cs` pin everything on this page: they fail if a path stops
  answering or a metric name, type or label value changes.

## Public paths

Links to these pages always work. Each is a page on SHIP's own address (`Ship__Hosting__PublicUrl`), opened in the
browser; none takes parameters another app needs to send.

| Path | What it is | Signed in? |
|---|---|---|
| `/signin` | Sign in | No |
| `/forgot` | Forgot password: reset it with a code, security answers or an authenticator app | No |
| `/forgot-username` | Forgot username | No |
| `/password` | Change password (knowing the current one, even an expired one) | No (or yes, for the signed-in account) |
| `/register` | Create an account, when an admin turned self-registration on (otherwise it says it isn't available) | No |
| `/me` | My profile | Yes: SHIP asks to sign in first and comes back |

A home portal's "Forgot your password?", "Change your password" and "Create an account" links can point straight at
`/forgot`, `/password` and `/register`.

## Health

Both are anonymous plain-text `GET` endpoints on the website port, not rate-limited, not affected by
`Admin:AllowedNetworks` or extra host names, and never cached (`Cache-Control: no-store`).

| Path | Answers |
|---|---|
| `/healthz` | Liveness: `200` with `Healthy` while the portal process runs. Docker's `HEALTHCHECK` uses it |
| `/healthz/ready` | Readiness: `200` with `ready` while a broker is connected (or direct LDAP mode serves the portal), otherwise `503` with `not ready: broker not connected`. The same signal as `ship_broker_connected`: a connection, not an end-to-end sign-in test (in direct LDAP mode it doesn't reach the directory) |

## Metrics

Served at `/metrics` (Prometheus text format 0.0.4) only when an admin turns them on and protects them with a bearer
token, a list of networks or both. See [deployment.md](deployment.md#metrics).

| Metric | Type | Labels |
|---|---|---|
| `ship_broker_connected` | gauge | none. `1` while a broker (or direct LDAP mode) serves the portal, otherwise `0` |
| `ship_active_sessions` | gauge | none. Signed-in sessions used within the idle timeout |
| `ship_sign_ins_total` | counter | `method`: `password`, `entra`, `authenticator`; `outcome`: `success`, `next_step`, `refused`, `throttled`, `error` |
| `ship_recoveries_total` | counter | `method`: `email_code`, `push_code`, `questions`, `authenticator`; `outcome`: `success`, `next_step`, `refused`, `throttled`, `error` |
| `ship_recovery_resets_total` | counter | `outcome`: `success`, `refused`, `throttled`, `error` |

Every combination of label values is always published (starting at 0), so a dashboard never has to guess whether a
series exists. Label values only ever come from these lists: never usernames, addresses or anything from a request.
Counters start again at 0 when the portal restarts.
