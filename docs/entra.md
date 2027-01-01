# Sign in with Microsoft Entra ID

SHIP can offer **Sign in with Microsoft** next to the username and password form. It's meant for domains synced to Entra ID
with Entra Connect: people sign in with their Microsoft account (with whatever MFA and Conditional Access you require there)
and land in SHIP as their own AD account.

This page walks through the app registration and the settings on both sides. Nothing here gives SHIP any rights in Entra
ID or in Microsoft Graph: the app registration only lets SHIP ask Microsoft who someone is.

## How it works

1. The sign-in page shows the button when the broker's `EntraSignIn` policy is on.
2. The button posts a form (with antiforgery) to `/auth/entra/start`; a plain visit to that address only shows the sign-in
   page, so another page can't start or replace a sign-in. The portal sends the browser to Microsoft with an OpenID Connect
   authorization code request (PKCE, a random `state`, and a `nonce` derived from the browser session it's about to
   create). Those values wait in a short-lived, encrypted cookie (`__Host-ship.entra` over https). The answer to the post is
   a small page that goes on to Microsoft by itself (a refresh, with a link in case it doesn't), not a redirect: browsers
   hold a redirect after a form post to the page's CSP `form-action`, which stays SHIP alone.
3. Microsoft signs the person in and sends the browser back to `/auth/entra/callback` with a code. The portal checks the
   `state`, redeems the code at Microsoft's token endpoint (proving it's the registered app with a certificate, see below)
   and receives an ID token.
4. The portal hands the raw ID token to the broker. **The broker checks it itself** and trusts nothing the portal says about
   it:
   - the signature, against the signing keys Entra publishes for the app (the tenant's keys, or the app's own key when it
     has one, for example after SAML single sign-on or a claims-mapping policy was set up on it), which the broker fetches
     over HTTPS from `login.microsoftonline.com` (the metadata with `?appid=<client id>`), caches for 12 hours, and fetches
     again (at most every 5 minutes) when a token names a key
     it doesn't have yet;
   - the issuer (`https://login.microsoftonline.com/<tenant id>/v2.0`) and `tid` match the configured tenant, and the
     audience matches the configured client ID;
   - it's within its lifetime (2 minutes of clock skew allowed) and was issued in the last 10 minutes;
   - the nonce matches the browser session the ticket will belong to, so a token only works for the browser that asked for
     it;
   - it isn't a guest or other external account (`idp` claim), and it wasn't used to sign in before.
5. The broker finds the AD account (see [matching](#how-accounts-are-matched)), checks it the way a password sign-in would
   be checked (see [which rules apply](#which-rules-apply)), and issues the usual
   SHIP session ticket. Its sign-in time is the token's `auth_time`, when the person last actually entered credentials at
   Microsoft.

[architecture.md](architecture.md#why-the-broker-checks-entra-tokens) explains why the broker, not the portal, checks the
token.

## Before you start

- **Entra Connect** syncs your AD users to the tenant, including their on-premises SID (`onPremisesSecurityIdentifier`).
  It does by default.
- **The DC running the broker needs outbound HTTPS** (TCP 443) to `login.microsoftonline.com`, to fetch the tenant's
  signing keys. Nothing needs to reach the DC.
- **SHIP is reachable over HTTPS** at a stable address, for example `https://passwords.example.com`. Entra only accepts
  `https://` redirect URIs (except `http://localhost`).
- The portal needs outbound HTTPS to `login.microsoftonline.com` too, to redeem codes.

## 1. Register the app in Entra ID

In the [Microsoft Entra admin center](https://entra.microsoft.com), signed in as an Application Administrator (or higher):

1. **Entra ID › App registrations › New registration**
   - **Name:** `SHIP` (people see it if Microsoft ever asks for consent).
   - **Supported account types:** *Accounts in this organizational directory only* (single tenant).
   - **Redirect URI:** platform **Web**, `https://passwords.example.com/auth/entra/callback` (your SHIP address plus
     `/auth/entra/callback`).
   - Register, then copy the **Application (client) ID** and **Directory (tenant) ID** from the overview page.
2. **Authentication:** leave *Access tokens* and *ID tokens* under *Implicit grant and hybrid flows* **unchecked** (SHIP uses
   the authorization code flow), and leave *Allow public client flows* at **No**.
3. **Token configuration › Add optional claim › ID**, and tick:
   - `onprem_sid`: the synced AD SID, which SHIP matches accounts by (needed for the default matching);
   - `auth_time`: when the person last entered credentials, so an Entra sign-in can count as a recent sign-in for protected
     admin actions;
   - `upn`: only needed if you match by user principal name (SHIP never matches by `preferred_username`).

   `amr` is only needed if you turn on `RequireMfa`. It isn't in this list: Microsoft counts it as a v1.0 claim that v2.0
   tokens only carry when asked for in the **Manifest**. Open *Manifest* and add it to `optionalClaims.idToken`:
   `{ "name": "amr", "source": null, "essential": false, "additionalProperties": [] }`.

   If the portal offers to turn on the Microsoft Graph `email`/`profile` permissions for these claims, accept.
4. **API permissions:** SHIP only needs the delegated sign-in scopes `openid` and `profile` (and `email`, if step 3 added
   it). Remove `User.Read`, which new registrations get by default; SHIP never calls Microsoft Graph. Then **Grant admin
   consent for <your tenant>** so nobody sees a consent prompt.
5. **Certificates & secrets › Certificates › Upload certificate:** upload SHIP's certificate (next section). The thumbprint
   Entra shows should match the file's (on Windows, open the `.cer` file › Details › Thumbprint).

Optional, in **Enterprise applications › SHIP**:

- **Properties › Assignment required? › Yes**, then assign the users or groups who may use it, to limit Entra sign-in to them
  at Microsoft's end (the broker's `AllowedGroups` does the same with AD groups).
- A **Conditional Access** policy for the SHIP app is the best way to require MFA. `RequireMfa` in the broker policy is a
  second check on top.

### The certificate (no client secret needed)

The portal proves to Microsoft that it's the registered app with a certificate instead of a client secret. An admin creates
the certificate (RSA 2048, valid 3 years) with **Create certificate** in Settings › Sign in with Microsoft; the portal keeps
the private key in `/config/keys/entra-client.pfx`, readable only by the container's user. The private key never leaves
that folder. Nothing else creates it: not opening Settings, not the download, not a sign-in (which fails, and says so in
`docker logs ship`, until there is a certificate).

To get the public certificate, sign in to SHIP as a member of the broker's admin group, open Settings › Sign in with
Microsoft (it shows the redirect URI, and the certificate's thumbprint once it exists), press **Create certificate** if
there's none yet and reload the page, then **Download certificate**
(`https://passwords.example.com/admin/settings/entra/certificate`). It downloads `ship-entra-sign-in.cer`; upload that file
in step 5 above.

To replace it (for example before it expires): stop the container, delete `/config/keys/entra-client.pfx`, start it, create
and download the new certificate in Settings, upload it in Entra, then delete the old one there. Entra sign-in fails between
the restart and the upload.

**Client secret instead:** if you'd rather use a secret, create one under *Certificates & secrets › Client secrets* and give
it to the container as a Docker secret:

```yaml
    environment:
      - Ship__EntraSignIn__ClientSecretFile=/run/secrets/ship_entra_client_secret
    secrets:
      - ship_entra_client_secret
```

(`Ship__EntraSignIn__ClientSecret` works too, but then the secret is visible in the container's environment.) When a secret
is set, SHIP uses it instead of the certificate. Secrets expire after at most two years; set a reminder.

## 2. Turn it on in the broker policy

Add an `EntraSignIn` section to `C:\ProgramData\SHIP Broker\policy.json` on the DC (see [broker.md](broker.md#entrasignin-sign-in-with-microsoft)
for every setting) and restart the broker:

```json
{
  "EntraSignIn": {
    "Enabled": true,
    "TenantId": "00000000-0000-0000-0000-000000000000",
    "ClientId": "11111111-1111-1111-1111-111111111111"
  }
}
```

## 3. Tell the portal its public address

The redirect URI SHIP sends to Microsoft must match the one you registered exactly. SHIP builds it from the address the
request arrived on (through your reverse proxy's `X-Forwarded-Host` and `X-Forwarded-Proto`). If your proxy doesn't pass those
on, or SHIP is reachable under more than one name, set the address people use:

```yaml
    environment:
      - Ship__EntraSignIn__PublicBaseUrl=https://passwords.example.com
```

Use the same host name people open SHIP with: the sign-in remembers its state in a cookie for that host, so a callback to a
different host name fails with "That sign-in with Microsoft took too long or was started in another tab".

## 4. Try it

Open SHIP's sign-in page: **Sign in with Microsoft** appears above the username field. After signing in, the Application log
on the DC has event **1101** (*Sign-in with Microsoft Entra ID succeeded for jane.doe (matched by on-premises SID)*).

## How accounts are matched

`AccountMatching` in the broker policy decides how the token is tied to an AD account:

| Value | Matches | Notes |
|---|---|---|
| `OnPremisesSid` (default) | the token's `onprem_sid` to the account's objectSid | Needs the `onprem_sid` optional claim. Only users synced from this domain can sign in. Renaming an account or changing its UPN doesn't matter |
| `OnPremisesSidOrUserPrincipalName` | `onprem_sid` when the token has one, otherwise the token's `upn` claim | A token whose SID matches no account is refused, never retried by name. See the warning below |
| `UserPrincipalName` | the token's `upn` claim to `userPrincipalName` exactly | Never `preferred_username`, never a sAMAccountName. See the warning below |

> **Warning: matching by name can hand an AD account to someone else.** A cloud-only Entra user has no `onprem_sid`. If
> anyone who can create users in your tenant gives one the same UPN as an AD account that isn't synced (a service account,
> an account in an OU Entra Connect skips), matching by name signs them in as that AD account. Keep `OnPremisesSid` unless
> some of your users really aren't synced. To limit the damage, SHIP only allows name matching with `AllowedGroups` set (the
> broker otherwise keeps Entra sign-in off and logs event 1105 or 1107), and a name match never signs in to a protected
> account (`adminCount=1`, or a member, directly or nested, of Administrators, Domain Admins, Enterprise Admins, Schema
> Admins, the operator groups, Key Admins and the like) or a member of SHIP's admin group. Those accounts can still sign in
> with Microsoft when their SID matches.

## Which rules apply

An Entra sign-in never logs on to AD with a password, so the broker checks what Windows would otherwise check:

- the account is enabled and may use SHIP (not the built-in Administrator, Guest or krbtgt, not a computer);
- it hasn't expired (`accountExpires`) and isn't locked out;
- its password hasn't expired and doesn't have to be changed at next sign-in (`pwdLastSet` = 0). If it has, the person is
  sent to change it, exactly as after a password sign-in;
- when `AllowedGroups` is set, it's a member of one of those AD groups (nested membership counts);
- when `RequireMfa` is on, the token says MFA was used;
- after 10 refused sign-ins in 15 minutes the account is throttled (shared with password sign-in; refused
  [automatic](#signing-in-automatically) attempts don't count, as nobody can guess anything with them).

Logon hours and "log on to" workstation restrictions aren't checked: they apply to Windows logons, which an Entra sign-in
isn't. Use Conditional Access for the equivalent at Microsoft's end.

## Signing in automatically

Turn on **Sign people in automatically** (Settings › Sign in with Microsoft, or `SignInAutomatically` in the broker policy;
off by default) and someone who is already signed in at Microsoft doesn't see SHIP's sign-in page. Before showing it (or a
surface's "Sign in to SHIP"), the portal sends the browser to Microsoft with `prompt=none`, which signs in without showing
anything or says no:

- **Yes:** the person lands on the page they asked for. Everything above applies unchanged (matching, `AllowedGroups`,
  `RequireMfa`, SHIP's authenticator code if they'd be asked for one). The sign-in time is Microsoft's `auth_time`, so it
  never counts as a fresh sign-in for protected actions or an app's `max_age` unless Microsoft says so.
- **No** (`login_required`, `interaction_required`, `consent_required`, `account_selection_required`, a refused account, or
  anything else): the usual sign-in page, without an error.

It doesn't try:

- again **within 5 minutes** of trying in a tab (a hidden frame inside a portal doesn't count: its own limit is once a
  minute);
- after **signing out** of SHIP (the account pages, "Switch account", an app's sign-out through `/oidc/logout`, a
  "Wasn't me" link) or after someone ends the session (another device, an admin, a password reset), until they sign in by
  clicking. Sessions that just time out are tried again;
- for an account whose sessions were all ended (a password change or reset, "sign out everywhere", an admin, "Wasn't me"),
  in any browser and after portal restarts too, until that account signs in by clicking. (If the portal's session list
  can't be saved and it restarts before it can, that note is lost with the list.) A single session ended from "Where
  you're signed in" is remembered only until the portal restarts;
- when the sign-in page says why it asks (a session that ended, an error, signing in again for a protected action or an
  app's `prompt=login` or `max_age=0`), or for an open page whose session just ended;
- for anything but a page load: scripts, API calls, health checks, files and prefetches don't.

To use another account, sign out: the page then waits for a click.

**Why it didn't sign someone in** is in the portal's log, with Microsoft's error and `AADSTS` code.

**With "Always open SHIP inside" a portal,** a signed-out tab asks Microsoft first and then moves into the portal, so it's
signed in even where the browser keeps Microsoft's cookie from frames.

**Inside a home portal.** A framed sign-in page or surface shows its button as usual while a hidden frame on it asks
Microsoft. It needs the portal and SHIP on the same site (as signing in inside the frame does anyway) and a browser that
sends Microsoft's cookies to a frame:

| Browser | A tab of its own | Inside the portal's frame |
|---|---|---|
| Edge, Chrome | Works | Works unless third-party cookies are blocked (for example Incognito) |
| Firefox | Works | No (Total Cookie Protection keeps Microsoft's cookies out): the button stays |
| Safari | Works, subject to its tracking prevention | No: the button stays |

The frame column is what the browsers' cookie rules say; SHIP's tests can't run real browsers against Microsoft. Where the
frame can't, have the portal [sign in with SHIP](oidc-provider.md#signing-in-to-an-app): signing in to the portal then
signs in to SHIP too, in a tab of SHIP's own. In a portal that isn't allowed the account and password pages, a second step
(an authenticator code) waits for a click too.

While the setting is on, a framed sign-in page or surface adds `frame-src 'self' https://login.microsoftonline.com` to
its Content-Security-Policy, and the last page of the hidden frame may be framed by the same hosts as SHIP.

**A card the portal opens.** When the portal loads a surface (a card) in its frame and nobody is signed in, the card's own
frame goes to Microsoft and straight back to the card, signed in: no signed-out page first and no second load, with the
card's `#fragment` kept. The hidden frame can't tell whether that works, since it's held to SHIP's CSP and not the
portal's `frame-src`, so each browser finds out once: with no record yet, the next card tries. A card's trip that comes
back signed in is remembered (`ship.entra-direct-ok`, 30 days). One that signs nobody in, needs a second step, or never
comes back (a frame stopped by the portal's CSP or an error page Microsoft won't let be framed) turns it off for 30 days
(`ship.entra-direct-off`), and only a later card's own sign-in turns it back on, never the hidden frame's. So a portal
whose CSP keeps Microsoft out costs a browser one blank card load every 30 days. A trip that never comes back is noticed
at the next card load, however much later: each trip notes when it started (`ship.entra-direct-tried`, until the callback
clears it) and drops the mark as it leaves, and one still open after 20 seconds counts as failed. Only the portal's own load (`Sec-Fetch-Site: same-site`) goes;
otherwise, and for SHIP's own loads in the frame, the card asks the old way (the hidden frame above). A try that doesn't
sign in goes back to the card as it was (`?auto=off`). All three cookies are `__Host-` cookies over https.

## Recent sign-ins and admin actions

The admin console asks for a fresh sign-in before password resets and changes to protected accounts. When an admin signs in
again from that prompt with **Sign in with Microsoft**, SHIP asks Microsoft to make them enter their credentials again
(`prompt=login`, `max_age=0`) and uses the new token's `auth_time` as the sign-in time. Without the `auth_time` optional
claim, an Entra sign-in still works but never counts as recent; those admins re-enter their AD password for protected
actions instead. While that's so, SHIP shows admins a warning with the steps to add the claim, on the Users page (the
admin console's first page) and under **Settings › Sign in with Microsoft**. It goes away after the next Microsoft sign-in
that has the claim. SHIP can't count a repeated sign-in as recent without it: that it asked Microsoft for credentials
doesn't prove anyone typed them. Apps that [sign in with SHIP](oidc-provider.md#signing-in-to-an-app) get no token at all from a
Microsoft sign-in without it: every ID token carries `auth_time`, so SHIP answers `login_required`. People can still sign in
to those apps with their AD username and password.

## Troubleshooting

| What you see | Where to look | Usual cause |
|---|---|---|
| Microsoft shows *AADSTS50011* (redirect URI mismatch) | Microsoft's error page | The registered redirect URI isn't exactly SHIP's address plus `/auth/entra/callback`. Set `Ship__EntraSignIn__PublicBaseUrl` |
| "Microsoft couldn't complete the sign-in" | container log: *Microsoft refused to redeem a sign-in code ... AADSTS700027* or *AADSTS7000215* | The certificate isn't uploaded (or was replaced), or the client secret is wrong or expired |
| "Your Microsoft account isn't linked to an account that can sign in here" | event **1102** on the DC | *the token has no on-premises SID*: add the `onprem_sid` optional claim (Token configuration › Add optional claim › ID) or the user isn't synced from AD. *No AD account matches its on-premises SID*: the user is synced from a different domain. Otherwise the account is disabled, built-in, expired, locked out, not in `AllowedGroups`, or a protected account matched by name |
| "Your Microsoft sign-in couldn't be verified" | event **1103** on the DC | Wrong `TenantId` or `ClientId` in policy.json, the DC's clock is off, or a guest account |
| "This sign-in needs multifactor authentication" | event **1102** on the DC | `RequireMfa` is on and the token doesn't say MFA was used. *The token has no amr claim at all*: add `amr` to `optionalClaims.idToken` in the app's **Manifest** (it isn't offered under Token configuration). Otherwise the sign-in didn't use MFA: require it with Conditional Access or security defaults |
| "SHIP couldn't reach Microsoft to check your sign-in" | event **1104** on the DC | The DC can't reach `login.microsoftonline.com` over HTTPS (firewall, proxy, DNS) |
| No button on the sign-in page | `EntraSignIn` in policy.json, event 1107 or 2006 on the DC | `Enabled` is off, `TenantId` or `ClientId` isn't a GUID, name matching without `AllowedGroups`, or a setting can't be read |
