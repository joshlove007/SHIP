using Ship.Broker.Core.DirectoryText;
using Ship.Core.Naming;
using Ship.Core.Registration;

namespace Ship.Broker.Core.Registration;

/// <summary>
/// Everything the broker writes for a new self-registered account. The names come from <see cref="AccountNameGenerator"/>
/// and the container from the policy; nothing here is taken from the request as-is.
/// </summary>
public sealed record NewDirectoryUser(
    string Container,
    GeneratedAccountNames Names,
    string GivenName,
    string? Initials,
    string Surname,
    string RecoveryEmail,
    string MobilePhone,
    string StreetAddress,
    string City,
    string State,
    string PostalCode,
    CountryOption Country,
    string? Description)
{
    public string DistinguishedName => $"CN={RelativeDistinguishedName.EscapeValue(Names.CommonName)},{Container}";

    /// <summary>
    /// Written to <c>adminDescription</c> and unique to this attempt, so an account whose creation had no clear answer can be
    /// told apart from one someone else made with the same name.
    /// </summary>
    public string Marker { get; init; } = $"SHIP self-registration {Guid.NewGuid():N}";
}
