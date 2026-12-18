namespace Ship.Broker.Core.DirectoryText;

/// <summary>Cleans up what someone typed as their username.</summary>
public static class LoginName
{
    public const int MaxLength = 256;

    /// <summary>Accepts <c>user</c>, <c>DOMAIN\user</c> and <c>user@domain</c>; returns the name to look up, or null.</summary>
    public static string? Normalize(string? input)
    {
        var value = input?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > MaxLength || value.Any(char.IsControl))
        {
            return null;
        }

        var slash = value.IndexOf('\\', StringComparison.Ordinal);
        if (slash >= 0)
        {
            value = value[(slash + 1)..];
        }

        return value.Length == 0 || value.Contains('\\', StringComparison.Ordinal) ? null : value;
    }

    /// <summary>
    /// The name the directory also looks <paramref name="login"/> up as. <c>name@suffix</c>, for any suffix the directory
    /// knows as its own (the AD DNS domain, the forest's UPN suffixes, the registration suffix), is also tried as the
    /// sAMAccountName <c>name</c>, so that suffix is dropped; any other suffix is part of the name. Active Directory's
    /// lookup and anything that has to treat names the same way (decoy questions) use this one rule.
    /// </summary>
    public static string LookupKey(string login, IEnumerable<string> knownSuffixes)
    {
        ArgumentNullException.ThrowIfNull(login);
        ArgumentNullException.ThrowIfNull(knownSuffixes);
        var at = login.LastIndexOf('@');
        if (at <= 0)
        {
            return login;
        }

        var suffix = login[(at + 1)..];
        return knownSuffixes.Any(known => string.Equals(known?.Trim().TrimStart('@'), suffix, StringComparison.OrdinalIgnoreCase)) ? login[..at] : login;
    }
}