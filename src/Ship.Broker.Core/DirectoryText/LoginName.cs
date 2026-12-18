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
}
