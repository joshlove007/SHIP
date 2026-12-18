using System.Text.RegularExpressions;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>What the names of a new object may look like, checked before anything is sent to the directory.</summary>
public static partial class AdminNewObjectRules
{
    /// <summary>cn and ou take at most 64 characters.</summary>
    public const int MaxNameLength = 64;

    /// <summary>The pre-Windows 2000 sign-in name of users, which Windows limits to 20 characters.</summary>
    public const int MaxUserSamLength = 20;

    /// <summary>Groups have no sign-in, so their pre-Windows 2000 name may be longer.</summary>
    public const int MaxGroupSamLength = 64;

    /// <summary>NetBIOS computer names are at most 15 characters (the account adds a $).</summary>
    public const int MaxComputerNameLength = 15;

    public const int MaxUpnPrefixLength = 64;
    public const int MaxDisplayNameLength = 256;
    public const int MaxPersonNameLength = 64;
    public const int MaxInitialsLength = 6;
    public const int MaxDescriptionLength = 1024;
    public const int MaxMailLength = 256;

    /// <summary>An object's name in its container: trimmed, 1 to 64 characters, no control characters (it's escaped when the DN is built).</summary>
    public static bool IsName(string? value) =>
        value is { Length: > 0 and <= MaxNameLength } && value.Trim() == value && !value.Any(char.IsControl);

    /// <summary>Optional plain text (a person's name, a description): no control characters, at most <paramref name="max"/> characters.</summary>
    public static bool IsText(string? value, int max) =>
        value is null || (value.Length <= max && value.Trim() == value && !value.Any(char.IsControl));

    /// <summary>
    /// A pre-Windows 2000 name for a user (<paramref name="max"/> 20) or group: none of the characters Windows refuses, not
    /// only dots and spaces, and not ending with a dot.
    /// </summary>
    public static bool IsSamAccountName(string? value, int max) =>
        value is { Length: > 0 } && value.Length <= max && value.Trim() == value && SamAccountName().IsMatch(value) &&
        value.Any(c => c is not ('.' or ' ')) && !value.EndsWith('.');

    /// <summary>A NetBIOS computer name: letters, digits and hyphens, at most 15, not only digits, not starting or ending with a hyphen.</summary>
    public static bool IsComputerName(string? value) =>
        value is not null && ComputerName().IsMatch(value) && !value.All(char.IsAsciiDigit);

    /// <summary>The part of a UPN before the @: no spaces, @ or characters that would need quoting.</summary>
    public static bool IsUpnPrefix(string? value) => value is { Length: > 0 and <= MaxUpnPrefixLength } && UpnPrefix().IsMatch(value) && !value.StartsWith('.') && !value.EndsWith('.');

    public static bool IsDomainName(string? value) => value is { Length: > 0 and <= 253 } && DomainName().IsMatch(value);

    /// <summary>An email address of the plain kind: local@domain, no spaces.</summary>
    public static bool IsMail(string? value) =>
        value is { Length: > 0 and <= MaxMailLength } && value.LastIndexOf('@') is var at and > 0 && UpnPrefix().IsMatch(value[..at]) && IsDomainName(value[(at + 1)..]);

    [GeneratedRegex("""\A[^"/\\\[\]:;|=,+*?<>@\p{Cc}]+\z""", RegexOptions.CultureInvariant)]
    private static partial Regex SamAccountName();

    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?\z", RegexOptions.CultureInvariant)]
    private static partial Regex ComputerName();

    [GeneratedRegex("""\A[^\s@"(),:;<>\[\]\\\p{Cc}]+\z""", RegexOptions.CultureInvariant)]
    private static partial Regex UpnPrefix();

    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex DomainName();
}
