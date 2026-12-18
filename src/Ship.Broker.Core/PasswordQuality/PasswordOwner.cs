using Ship.Core.Passwords;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// The person a new password is for, as far as the flow knows them: the names the password mustn't contain.
/// <see cref="Label"/> names them in the event log.
/// </summary>
public sealed record PasswordOwner(string Label, string? SamAccountName, string? DisplayName, string? GivenName = null, string? Surname = null)
{
    public static PasswordOwner From(DirectoryAccount account, PersonNames? names = null)
    {
        ArgumentNullException.ThrowIfNull(account);
        return new(account.SamAccountName, account.SamAccountName, account.DisplayName, names?.GivenName, names?.Surname);
    }

    /// <summary>
    /// The owner of an existing account, with its first name and surname read from the directory when
    /// <paramref name="rules"/> keep names out of passwords. Names that can't be read just aren't checked.
    /// </summary>
    public static async Task<PasswordOwner> ReadAsync(IAccountDirectory directory, DirectoryAccount account, PasswordRulesPolicy? rules, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(directory);
        ArgumentNullException.ThrowIfNull(account);
        if (rules is not { HasRules: true, RejectAccountNames: true })
        {
            return From(account);
        }

        try
        {
            return From(account, await directory.ReadNamesAsync(account, cancellationToken));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return From(account);
        }
    }

    /// <summary>Each name, and each part of one, of at least three characters.</summary>
    public IReadOnlyList<string> NameParts => PasswordWords.NameParts(SamAccountName, DisplayName, GivenName, Surname);

    /// <summary>
    /// What the strength estimate treats as this person's own words: the username and display name, the same ones the
    /// portal's meter uses, so both arrive at the same score.
    /// </summary>
    public IReadOnlyList<string?> StrengthInputs => [SamAccountName, DisplayName];
}
