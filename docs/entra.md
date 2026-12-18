# Sign in with Microsoft Entra ID

SHIP can offer **Sign in with Microsoft** next to the username and password form. It's meant for domains synced to Entra ID
with Entra Connect: people sign in with their Microsoft account (with whatever MFA and Conditional Access you require there)
and land in SHIP as their own AD account.

This page walks through the app registration and the settings on both sides. Nothing here gives SHIP any rights in Entra
ID or in Microsoft Graph: the app registration only lets SHIP ask Microsoft who someone is.

## How it works

1. The sign-in page shows the button when the broker's `EntraSignIn` policy is on.
2. The portal sends the browser to Microsoft with an OpenID Connect authorization code request (PKCE, a random `state`,
   and a `nonce` derived from the browser session it's about to create). Those values wait in a short-lived, encrypted
   cookie.
3. Microsoft signs the person in and sends the browser back to `/auth/entra/callback` with a code. The portal checks the
   `state`, redeems the code at Microsoft's token endpoint (proving it's the registered app with a certificate, see below)
   and receives an ID token.
4. The portal hands the raw ID token to the broker. **The broker checks it itself** and trusts nothing the portal says about
   it:
   - the signature, against the tenant's published signing keys, which the broker fetches over HTTPS from
     `login.microsoftonline.com`, caches for 12 hours, and fetches again (at most every 5 minutes) when a token names a key
     it doesn't have yet;
   - the issuer (`https://login.microsoftonline.com/<tenant id>/v2.0`) and `tid` match the configured tenant, and the
     audience matches the configured client ID;
   - it's within its lifetime (2 minutes of clock skew allowed) and was issued in the last 10 minutes;
   - the nonce matches the browser session the ticket will belong to, so a token only works for the browser that asked for
     it;
   - it isn't a guest or other external account (`idp` claim), and it wasn't used to sign in before.
5. The broker finds the AD account (see [matching](#how-accounts-are-matched)), applies the same rules as a password sign-in
   (disabled accounts, built-in accounts and computers can't sign in, repeated refusals are throttled), and issues the usual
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
   - `upn`: only needed if you match by user principal name;
   - `amr`: only needed if you turn on `RequireMfa`.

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

The portal proves to Microsoft that it's the registered app with a certificate instead of a client secret. It creates the
certificate (RSA 2048, valid 3 years) the first time it's needed and keeps the private key in `/config/keys/entra-client.pfx`,
readable only by the container's user. The private key never leaves that folder.

To get the public certificate, sign in to SHIP as a member of the broker's admin group and open
`https://passwords.example.com/admin/settings/entra/certificate` (the Settings area links to it). It downloads
`ship-entra-sign-in.cer`; upload that file in step 5 above. The first download also creates the certificate.

To replace it (for example before it expires): stop the container, delete `/config/keys/entra-client.pfx`, start it, download
the new certificate, upload it in Entra, then delete the old one there. Entra sign-in fails between the restart and the upload.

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
| `OnPremisesSidOrUserPrincipalName` | `onprem_sid` when the token has one, otherwise the user principal name | A token whose SID matches no account is refused, never retried by name |
| `UserPrincipalName` | the token's `upn` (else `preferred_username`) to `userPrincipalName` exactly | Never matches a sAMAccountName. Only safe if nobody can create Entra users whose UPN matches an AD account they don't own (for example cloud-only users with your synced UPN suffix) |

After matching, the account must be enabled and allowed to use SHIP (not the built-in Administrator, Guest or krbtgt, not a
computer), and, when `AllowedGroups` is set, be a member of one of those AD groups.

## Recent sign-ins and admin actions

The admin console asks for a fresh sign-in before password resets and changes to protected accounts. When an admin signs in
again from that prompt with **Sign in with Microsoft**, SHIP asks Microsoft to make them enter their credentials again
(`prompt=login`, `max_age=0`) and uses the new token's `auth_time` as the sign-in time. Without the `auth_time` optional
claim, an Entra sign-in still works but never counts as recent; those admins re-enter their AD password for protected
actions instead.

## Troubleshooting

| What you see | Where to look | Usual cause |
|---|---|---|
| Microsoft shows *AADSTS50011* (redirect URI mismatch) | Microsoft's error page | The registered redirect URI isn't exactly SHIP's address plus `/auth/entra/callback`. Set `Ship__EntraSignIn__PublicBaseUrl` |
| "Microsoft couldn't complete the sign-in" | container log: *Microsoft refused to redeem a sign-in code ... AADSTS700027* or *AADSTS7000215* | The certificate isn't uploaded (or was replaced), or the client secret is wrong or expired |
| "Your Microsoft account isn't linked to an account that can sign in here" | event **1102** on the DC | *no AD account matches its on-premises SID*: the `onprem_sid` optional claim is missing or the user isn't synced. Otherwise the account is disabled, built-in, or not in `AllowedGroups` |
| "Your Microsoft sign-in couldn't be verified" | event **1103** on the DC | Wrong `TenantId` or `ClientId` in policy.json, the DC's clock is off, or a guest account |
| "SHIP couldn't reach Microsoft to check your sign-in" | event **1104** on the DC | The DC can't reach `login.microsoftonline.com` over HTTPS (firewall, proxy, DNS) |
| No button on the sign-in page | `EntraSignIn` in policy.json, event 2006 on the DC | `Enabled` is off, `TenantId` or `ClientId` isn't a GUID, or a setting can't be read |
