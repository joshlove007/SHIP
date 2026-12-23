# SHIP as a sign-in provider for your apps (OpenID Connect)

SHIP can become the sign-in hub for the household's other apps: HomePort, Grafana, Portainer, Proxmox and anything else
that speaks OpenID Connect. People sign in with their directory account at SHIP, with SHIP's second factor, and the app
gets a signed token saying who they are. The app never sees a password.

## Status

**Core only: sign-in arrives in a later release.** It's being built in small steps:

| Step | What | State |
|---|---|---|
| S4 | The signing key on the broker, its rotation | **This release** (no Settings buttons yet) |
| | Discovery (`/.well-known/openid-configuration`) and the key set (`/oidc/jwks`) on the portal, the Settings panel with the key and its rotation buttons | Next |
| S5 | The app registry: who may use which app, client secrets | Next |
| S6, S7 | Sign-in itself (authorize, token, userinfo, sign-out) and the claims | Later |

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

## Rotating the key

Two steps, each by an admin with a recent sign-in (the buttons come to Settings, Apps with the next step; the broker
already has both operations):

1. **Prepare next key** makes a new key and publishes it next to the current one straight away. Settings shows its
   thumbprint: add it to every app that pins keys.
2. **Switch now** is allowed once the new key has been published for `KeyAnnouncePeriod` (7 days by default). From then on
   the new key signs, and the old one stays published for `RetiredKeyPeriod` (24 hours by default, far longer than any
   token SHIP signs lives), then is deleted.

Events 8400 to 8407 record every step ([broker.md](broker.md#7-event-ids)).
