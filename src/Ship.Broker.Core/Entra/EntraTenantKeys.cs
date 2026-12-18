using Microsoft.IdentityModel.Tokens;

namespace Ship.Broker.Core.Entra;

/// <summary>A tenant's OpenID Connect metadata, as far as checking ID tokens goes: its issuer and the keys it signs with.</summary>
public sealed record EntraTenantKeys(string Issuer, IReadOnlyList<SecurityKey> SigningKeys);
