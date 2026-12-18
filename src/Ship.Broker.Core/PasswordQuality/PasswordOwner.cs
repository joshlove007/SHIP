using Ship.Core.Passwords;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// The person a new password is for, as far as the flow knows them: the names the password mustn't contain.
/// <see cref="Label"/> names them in the event log.
/// </summary>
public sealed record PasswordOwner(string Label, string? SamAccountName, string? DisplayName, string? GivenName = null, string? Surname = null)
{
    public static PasswordOwner From(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        return new(account.SamAccountName, account.SamAccountName, account.DisplayName);
    }

    /// <summary>Each name, and each part of one, of at least three characters.</summary>
    public IReadOnlyList<string> NameParts => PasswordWords.NameParts(SamAccountName, DisplayName, GivenName, Surname);

    /// <summary>
    /// What the strength estimate treats as this person's own words: the username and display name, the same ones the
    /// portal's meter uses, so both arrive at the same score.
    /// </summary>
    public IReadOnlyList<string?> StrengthInputs => [SamAccountName, DisplayName];
}
