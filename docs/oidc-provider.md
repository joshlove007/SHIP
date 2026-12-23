# SHIP as a sign-in provider for your apps (OpenID Connect)

SHIP can become the sign-in hub for the household's other apps: HomePort, Grafana, Portainer, Proxmox and anything else
that speaks OpenID Connect. People sign in with their directory account at SHIP, with SHIP's second factor, and the app
gets a signed token saying who they are. The app never sees a password.

## Status

**Core only: sign-in arrives in a later release.** It's being built in small steps:

| Step | What | State |
|---|---|---|
| S4 | The signing key on the broker, its rotation | **This release** |
| | Discovery (`/.well-known/openid-configuration`) and the key set (`/oidc/jwks`) on the portal, the Settings panel with the key and its rotation buttons | **This release** |
| S5 | The app registry: who may use which app, client secrets | **This release** |
| | The ID token signing operation on the broker (no endpoint uses it yet) | **This release** |
| S6, S7 | Sign-in itself (authorize, token, userinfo, sign-out) and the profile, email and group claims | Later |

Apps follow the suite's [sign-in profile](suite/sign-in-profile.md).

## Broker mode only

The provider needs the [SHIP broker](broker.md) on a domain controller. In [direct LDAP mode](ldap.md) it's refused, and
Settings, Apps says why: the container would hold both the directory's service account and the key that signs for every
app, so anyone who took it over could sign in to every app as anyone. Keeping the key on the DC means a compromised
portal can't make a token by itself.

## Turning it on

Set **Issuer** in Settings, Apps (sign in with SHIP), or `OidcClients:Issuer` in `policy.json`, to SHIP's public address,
written exactly as the portal's `Ship__Hosting__PublicUrl`, for example `https://ship.example.com`: lowercase, no default
port, nothing after the host name. Apps compare the issuer exactly, character for character. Until it's set, the
provider is off and no key is made.

## Registering an app

Apps are registered by a SHIP admin in Settings, Apps (sign in with SHIP), never by the app itself. Each has a client ID,
a name, its exact redirect URIs (https, or http to `localhost` while setting up; no wildcards), who may use it
(`AllowedGroups`: groups, or `everyone`; never empty), the scopes it may ask for, the groups it may see when it asks for
`groups` (`GroupClaimFilter`, required then), whether it needs a second factor, and whether it's the home portal (at most
one app). [broker.md](broker.md#oidcclients-sign-in-with-ship-for-other-apps) lists every setting.

**Client secrets.** Save the app, then select **New secret for** it under the list. The broker makes a 256-bit secret and
saves only its SHA-256 hash; SHIP shows the secret once, in a dialog, and never again. Copy it into the app then. Making a
new one replaces the old at once. Settings refuses a hash SHIP didn't just make, so nobody can choose a secret.

## Discovery and keys

Once the issuer is set, apps find SHIP at `<issuer>/.well-known/openid-configuration` and its keys at `<issuer>/oidc/jwks`
([integration-contract.md](integration-contract.md#sign-in-provider-discovery-and-keys-contract-version-3)). Both are
public, anonymous and readable from any site (CORS `*`), never framed, and cached briefly (5 minutes and 1 minute). The
portal asks the broker for the keys at most once a minute; when the broker can't be reached it serves the last key set for
up to an hour, then `503`, never an empty set. Both answer `404` while the provider is off, including when the broker's
issuer and `Ship__Hosting__PublicUrl` differ by even a slash (Settings, Apps says so). The sign-in endpoints discovery
names (`/oidc/authorize`, `/oidc/token`, `/oidc/userinfo`, `/oidc/logout`) answer `501` until sign-in arrives, and
back-channel logout is listed as not supported yet.

## The signing key

- **Where:** an RSA-3072 key (RS256) in the DC's machine key store, created by the broker and non-exportable, like the
  key the broker's channel certificate uses. The service can sign with it; nobody can copy it off the DC, and the portal
  never sees it.
- **Which key is which:** `oidc-keys.json` in `C:\ProgramData\SHIP Broker` lists the current key, an announced next key
  and replaced keys still published. It holds names and thumbprints only.
- **Key IDs:** each key's `kid` is its [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) JWK thumbprint (SHA-256,
  base64url). Apps that pin keys pin these thumbprints, as a list.
- **The key set is a list from the start:** the current key, plus any announced and retiring ones, each with its own
  `kid`. A later version with several brokers (C40) adds each broker's key to the same list.
- **No backup, on purpose.** A rebuilt DC makes a new key and apps pin it again, just as a reinstalled broker has to be
  paired again. Apps keep their own break-glass sign-in for that (sign-in profile §5).

## What the broker signs

The portal never gets the key, and it can't make the broker sign whatever it likes either. The broker's only signing
operation builds the whole token itself: a fixed header (RS256, `JWT`, the current key's `kid`), the issuer from its own
settings, `sub` from its own session ticket (the account's objectGUID), `aud` from the app registry, and `amr`, `acr` and
`auth_time` from how the person signed in. The portal names the app and passes on the app's `nonce`, `max_age` and
`acr_values`, and a request with anything more (claims, a header, an issuer) is refused. The account must be allowed to
use the app, and an app that requires a second factor gets one or nothing. Profile, email and group claims come with
sign-in itself.

## Rotating the key

Two steps, each by an admin with a recent sign-in, under **Signing key** in Settings, Apps:

1. **Prepare next key** makes a new key and publishes it next to the current one straight away. Settings shows its
   thumbprint: add it to every app that pins keys.
2. **Switch now** is allowed once the new key has been published for `KeyAnnouncePeriod` (7 days by default). From then on
   the new key signs, and the old one stays published for `RetiredKeyPeriod` (24 hours by default, far longer than any
   token SHIP signs lives), then is deleted.

Events 8400 to 8407 record every step ([broker.md](broker.md#7-event-ids)).
