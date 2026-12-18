namespace Ship.Broker.Core.OneTimeCodes;

/// <summary>A freshly issued code. Only the mail to the account's owner may contain <see cref="Code"/>.</summary>
/// <param name="Generation">Which issue this was, so <see cref="OneTimeCodeService.Revoke(string, string, IssuedCode)"/> only drops this one.</param>
public sealed record IssuedCode(string Code, DateTimeOffset ExpiresAt, long Generation = 0)
{
    public override string ToString() => $"{nameof(IssuedCode)} {{ ExpiresAt = {ExpiresAt:O} }}";
}
