# Monitoring

SHIP gives you three ways to watch it: the **event log** on the DC (always on), **syslog forwarding** to a SIEM or log
server, and **Prometheus metrics** from the portal. Uptime monitors can also poll its [health checks](#health-checks).

## The event log

The broker writes every sign-in, reset, console change and refusal to the DC's **Application** log, source
**SHIP Broker**, with an event ID per kind of event. Each event carries who did it (`Actor`), what it was about
(`Targets`) and the operation, but never a password, code, token or attribute value.

- The console's **Activity** page reads it for you, with filters and CSV export.
- In direct LDAP mode the same events go to the container log (`docker logs ship`).
- The full list of IDs is in [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#7-event-ids); [Troubleshooting](Troubleshooting.md) has the
  common ones.

## Syslog forwarding

**Settings › Audit forwarding** sends the same events to a syslog server (Graylog, rsyslog, Wazuh, a SIEM) as RFC 5424
messages, with the event ID, actor, targets, outcome and the browser's address as structured data.

1. **Server** and **Port** (6514 for TLS, 514 otherwise).
2. **Protocol**: **Tls** (recommended), Tcp or Udp (which can lose messages silently).
3. For TLS with a private CA: paste its PEM under **CA certificate**, or pin the server's key with **Public key pin**.
4. Optional filters: **Minimum severity** and **Event IDs** (for example `7000-7999` for the admin console only).
5. **Send test event** sends one message (event 8306) with the saved settings and shows the result. It works before
   forwarding is turned on.
6. Turn on **Forward audit events** and save.

![Audit forwarding in Settings](images/settings-audit-forwarding.png)

While the server can't be reached, events wait in memory (up to **Queue size**, then the oldest are dropped and counted).
Events 8301 (can't reach the server), 8302 (events dropped) and 8303 (reachable again) tell you how it's going.

## Prometheus metrics

The portal can serve metrics at `/metrics` on the website port. It's off by default, and stays off until it's protected
by a bearer token, a list of networks, or both.

1. Put a token of at least 16 characters in a file and give it to the container as a Docker secret named
   `ship_metrics_token`:

   ```yaml
       environment:
         - Ship__Metrics__Enabled=true
       secrets:
         - ship_metrics_token
   secrets:
     ship_metrics_token:
       file: ./ship_metrics_token.txt
   ```

2. Scrape it from Prometheus with that token:

   ```yaml
   scrape_configs:
     - job_name: ship
       static_configs:
         - targets: ['ship:8080']
       authorization:
         credentials_file: /etc/prometheus/ship_metrics_token.txt
   ```

3. Import [grafana-dashboard.json](https://github.com/joshlove007/SHIP/blob/main/docs/grafana-dashboard.json) into Grafana for a ready-made dashboard.

If `/metrics` stays off, `docker logs ship` has event 8311 with the reason.

What you get: sign-ins by method and outcome, recoveries and resets, registrations, bot checks, whether the broker is
connected and how fast it answers, live sessions, and (from the broker) emails and push messages sent or failed and
audit events forwarded or dropped. Labels never hold usernames or addresses. The full list and the network option are in
[deployment.md](https://github.com/joshlove007/SHIP/blob/main/docs/deployment.md#metrics).

## Health checks

Two anonymous endpoints on the website port answer uptime monitors (Uptime Kuma, a dashboard, a load balancer):

- `/healthz` says the portal is running (`200 Healthy`). Docker's own health check uses it.
- `/healthz/ready` also says whether the broker is there: `200 ready` while it's connected (or direct LDAP mode serves
  the portal), `503 not ready: broker not connected` otherwise. It's the same signal as `ship_broker_connected`, without
  turning on metrics. It doesn't try a sign-in, so in direct LDAP mode it stays at 200 while the LDAP server is down.

## What to alert on

| Signal | Why |
|---|---|
| `ship_broker_connected == 0`, or `/healthz/ready` answering 503 | The broker is down or can't reach the portal: sign-in and everything else stop |
| A rise in `ship_sign_ins_total{outcome="refused"}` or `{outcome="throttled"}` | Someone may be guessing passwords |
| `ship_mail_sends_total{outcome="failure"}` growing | Codes and notices aren't arriving |
| `ship_audit_events_dropped_total` growing | The syslog server has been unreachable for a while |
| Event 5201 (Critical) | Someone used a "Wasn't me" link: check that account |
| Event 3006 | `policy.json` couldn't be read when the broker started, so features that read it refuse until it's fixed |
| Event 8003 | An edit to `policy.json` can't be used; the last good settings stay in effect, but the edit you made isn't |
