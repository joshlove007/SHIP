namespace Ship.Broker.Core.OneTimeCodes;

/// <summary>A freshly issued code. Only the mail to the account's owner may contain <see cref="Code"/>.</summary>
public sealed record IssuedCode(string Code, DateTimeOffset ExpiresAt)
{
    public override string ToString() => $"{nameof(IssuedCode)} {{ ExpiresAt = {ExpiresAt:O} }}";
}
