# Sign in with Microsoft

With your AD users synced to Microsoft Entra ID by Entra Connect, SHIP can offer **Sign in with Microsoft** next to the
username and password. People sign in at Microsoft (with whatever MFA and Conditional Access you require there) and land
in SHIP as their own AD account. The **broker checks every token itself**: the portal only passes it on.

This page is the step-by-step version. [entra.md](https://github.com/joshlove007/SHIP/blob/main/docs/entra.md) has every detail and the reasons behind them.

## Before you start

- Entra Connect syncs your users with their on-premises SID (it does by default).
- The **DC running the broker** can reach `https://login.microsoftonline.com` (to fetch Microsoft's signing keys), and so
  can the **portal** (to redeem sign-in codes).
- SHIP has a stable HTTPS address, for example `https://ship.example.com`.
- You can sign in to the [Entra admin center](https://entra.microsoft.com) as an Application Administrator or higher.

## 1. Register the app

1. **Entra ID › App registrations › New registration.**
   - **Name:** `SHIP`.
   - **Supported account types:** *Accounts in this organizational directory only*.
   - **Redirect URI:** platform **Web**, `https://ship.example.com/auth/entra/callback`. Settings › Sign in with
     Microsoft shows the exact URI SHIP expects.
2. **Register**, then copy the **Application (client) ID** and the **Directory (tenant) ID** from the overview.
3. **Authentication:** leave *Access tokens* and *ID tokens* under implicit grant **unticked**, and *Allow public client
   flows* at **No**.

## 2. Add the optional claims

**Token configuration › Add optional claim › ID**, and tick:

| Claim | Why |
|---|---|
| `onprem_sid` | How SHIP finds the AD account (the default matching). **Required** |
| `auth_time` | When the person last entered credentials, so an Entra sign-in can count as recent for protected admin actions. Without it, admins re-enter their AD password for those, and apps that sign in with SHIP turn Microsoft sign-ins away |
| `upn` | Only if you match accounts by user principal name (not recommended) |

If the portal offers to add the Microsoft Graph `email` or `profile` permission for these claims, accept.

**`amr` is different.** It's only needed if you turn on **Require multifactor authentication** in SHIP, and Token
configuration doesn't list it (Microsoft treats it as a v1.0 claim). Open **Manifest** and add it to
`optionalClaims.idToken`:

```json
"optionalClaims": {
  "idToken": [
    { "name": "amr", "source": null, "essential": false, "additionalProperties": [] }
  ]
}
```

(Keep the claims step 2 already added in that list.)

## 3. API permissions

SHIP only needs the delegated sign-in scopes `openid` and `profile` (and `email` if you added it). **Remove
`User.Read`**, which new registrations get by default: SHIP never calls Microsoft Graph. Then choose **Grant admin
consent for** your tenant, so nobody sees a consent prompt.

## 4. Certificate or client secret

SHIP proves it's the registered app with a **certificate it creates itself** when you ask. The private key stays in the
container's `/config/keys`; you only upload the public part.

1. In SHIP, open **Settings › Sign in with Microsoft**. It shows the redirect URI and, the first time, **Create
   certificate**. Press it and reload the page: it then shows the certificate's thumbprint and **Download certificate**.

   ![Sign in with Microsoft in Settings](images/settings-entra.png)

2. In Entra, **Certificates & secrets › Certificates › Upload certificate**, and upload `ship-entra-sign-in.cer`.
3. Check the thumbprint Entra shows matches the one in Settings.

**Prefer a client secret?** Create one under *Certificates & secrets › Client secrets* and give it to the container as a
Docker secret with `Ship__EntraSignIn__ClientSecretFile=/run/secrets/ship_entra_client_secret`. When a secret is set,
SHIP uses it instead of the certificate. Secrets expire after at most two years, so set a reminder. The certificate
lasts three years; [entra.md](https://github.com/joshlove007/SHIP/blob/main/docs/entra.md#the-certificate-no-client-secret-needed) explains how to replace it.

## 5. Turn it on in SHIP

In **Settings › Sign in with Microsoft**:

1. Turn on **Allow sign in with Microsoft**.
2. Paste the **Directory (tenant) ID** and **Application (client) ID**.
3. Keep **Match accounts by: On premises sid**. Matching by user principal name lets anyone who can create an Entra user
   with the same UPN as an AD account sign in as it; SHIP only allows it together with **Only members of these groups**,
   and never for admins.
4. Optional: **Only members of these groups** to limit who can use it.
5. Save.

**Want people who are already signed in at Microsoft to skip the sign-in page?** Also turn on **Sign people in
automatically** (off by default). SHIP asks Microsoft without showing anything; if Microsoft needs them, or they signed out
of SHIP, they see the sign-in page as usual. [entra.md](https://github.com/joshlove007/SHIP/blob/main/docs/entra.md#signing-in-automatically)
says when it tries, and which browsers can do it inside a home portal.

If people reach SHIP under more than one name, or your proxy doesn't send `X-Forwarded-Host`, set
`Ship__EntraSignIn__PublicBaseUrl=https://ship.example.com` on the container so the redirect URI always matches.

## 6. Require MFA: Conditional Access or RequireMfa?

| | Conditional Access | SHIP's **Require multifactor authentication** |
|---|---|---|
| Where | Entra admin center, a policy for the SHIP app | Settings › Sign in with Microsoft |
| What it does | Microsoft asks for MFA (and anything else you require: compliant device, location) before it signs the person in | The broker refuses a token that doesn't say MFA was used |
| Needs | Entra ID P1 or higher | The `amr` claim in the Manifest (step 2) |
| Recommendation | **The better place to require MFA** | A second check on top, or when you can't use Conditional Access |

Separately, SHIP's own authenticator app step can still be asked for after a Microsoft sign-in.
**Authenticator app › Trust Microsoft's multifactor sign-in** (on by default) skips it when the token shows Microsoft
already asked for a second factor.

## 7. Try it

Open SHIP's sign-in page in a private window: **Sign in with Microsoft** appears above the username. After signing in,
the DC's Application log has event **1101**, naming the account and how it was matched.

Optional, in **Enterprise applications › SHIP › Properties**: set **Assignment required?** to **Yes** and assign the
users or groups who may use SHIP at Microsoft's end.

## When it doesn't work

| You see | Look at | Usual cause |
|---|---|---|
| AADSTS50011 at Microsoft | The redirect URI | It isn't exactly SHIP's address plus `/auth/entra/callback`. Set `Ship__EntraSignIn__PublicBaseUrl` |
| "Microsoft couldn't complete the sign-in" | `docker logs ship` (AADSTS700027 or AADSTS7000215) | The certificate isn't uploaded, or the secret is wrong or expired |
| "Your Microsoft account isn't linked to an account that can sign in here" | Event 1102 on the DC | The `onprem_sid` claim is missing, the user isn't synced, or the account is disabled, expired, locked out or outside the allowed groups |
| "Your Microsoft sign-in couldn't be verified" | Event 1103 | Wrong tenant or client ID, the DC's clock is off, or a guest account |
| "This sign-in needs multifactor authentication" | Event 1102 | Require MFA is on and the token has no `amr` claim (add it in the Manifest) or no MFA was used |
| "SHIP couldn't reach Microsoft to check your sign-in" | Event 1104 | The DC can't reach `login.microsoftonline.com` |
| No button on the sign-in page | Settings, events 1107 and 2006 | It's off, an ID isn't a GUID, or name matching without allowed groups |
