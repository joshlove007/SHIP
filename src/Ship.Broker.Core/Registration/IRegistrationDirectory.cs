using System.Globalization;
using System.Text;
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
}

public enum InitialPasswordOutcome
{
    Set,

    /// <summary>The domain's password policy refused it (length, complexity, contains the name).</summary>
    Rejected,
}

/// <summary>
/// The directory calls self-registration needs. On a DC they run with the broker's own rights, because a registrant has
/// no account yet; the broker only ever creates plain users in the configured OU.
/// </summary>
public interface IRegistrationDirectory
{
    /// <summary>
    /// True when any account already uses the sAMAccountName, userPrincipalName or mail address, or an object with the same
    /// common name exists in <paramref name="container"/>.
    /// </summary>
    Task<bool> IsNameTakenAsync(GeneratedAccountNames names, string container, CancellationToken cancellationToken);

    /// <summary>Creates the user, disabled and without a password. False when the name was taken in the meantime.</summary>
    Task<bool> CreateDisabledUserAsync(NewDirectoryUser user, CancellationToken cancellationToken);

    Task<InitialPasswordOutcome> SetInitialPasswordAsync(string distinguishedName, string password, CancellationToken cancellationToken);

    /// <summary>Turns the account on (a normal, enabled user account).</summary>
    Task EnableAsync(string distinguishedName, CancellationToken cancellationToken);

    /// <summary>Removes an account this broker just created, after a later step failed.</summary>
    Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken);
}

public static class RelativeDistinguishedName
{
    /// <summary>RFC 4514 escaping for a value placed in a DN, like the <c>Smith\, Ann</c> in <c>CN=Smith\, Ann,OU=...</c>.</summary>
    public static string EscapeValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is '\\' or ',' or '+' or '"' or '<' or '>' or ';' or '=' ||
                (i == 0 && c is ' ' or '#') || (i == value.Length - 1 && c == ' '))
            {
                builder.Append('\\').Append(c);
            }
            else if (char.IsControl(c))
            {
                foreach (var b in Encoding.UTF8.GetBytes(c.ToString()))
                {
                    builder.Append('\\').Append(b.ToString("X2", CultureInfo.InvariantCulture));
                }
            }
            else
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }
}
