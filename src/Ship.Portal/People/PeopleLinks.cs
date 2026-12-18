using System.Text.RegularExpressions;
using MudBlazor;
using Ship.Channel;

namespace Ship.Portal.People;

/// <summary>Contact links for directory values. Anything that doesn't look like an address or a number isn't linked.</summary>
internal static partial class PeopleLinks
{
    /// <summary>A mailto: or tel: link for the value, or null.</summary>
    public static string? For(PersonFieldKind kind, string value) => kind switch
    {
        PersonFieldKind.Email => Mailto(value),
        PersonFieldKind.Phone => Tel(value),
        _ => null,
    };

    public static string? Mailto(string value) => EmailAddress().IsMatch(value) ? $"mailto:{value}" : null;

    /// <summary>
    /// The digits (and a leading +) of a phone number; spaces, dashes, dots and brackets are only for reading. An extension
    /// at the end ("ext. 12", "extension 12", "x12", "#12") becomes RFC 3966's ";ext=12" instead of more digits to dial.
    /// Anything else in the value (other words) leaves it unlinked, since it can't be told what to dial.
    /// </summary>
    public static string? Tel(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var extension = Extension().Match(value);
        var number = extension.Success ? extension.Groups["number"].Value : value;
        if (!PhoneText().IsMatch(number))
        {
            return null;
        }

        var dialable = new string([.. number.Where(c => char.IsAsciiDigit(c) || c is '+' or '*' or '#')]);
        if (dialable.Count(char.IsAsciiDigit) < 3 || dialable.LastIndexOf('+') > 0)
        {
            return null;
        }

        return extension.Success ? $"tel:{dialable};ext={extension.Groups["extension"].Value}" : $"tel:{dialable}";
    }

    public static string IconOf(PersonFieldKind kind) => kind switch
    {
        PersonFieldKind.Email => Icons.Material.Outlined.Email,
        PersonFieldKind.Phone => Icons.Material.Outlined.Phone,
        _ => Icons.Material.Outlined.Info,
    };

    [GeneratedRegex(@"\A(?<number>.*?)[\s,;]*(?:extension|extn|ext|x|\#)\.?:?\s*(?<extension>[0-9]{1,10})\s*\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex Extension();

    [GeneratedRegex(@"\A[0-9+()\-./*#\s]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex PhoneText();

    [GeneratedRegex(@"\A[^\s@<>()\[\]\\,;:""?#&%/]+@[^\s@<>()\[\]\\,;:""?#&%/]+\.[^\s@<>()\[\]\\,;:""?#&%/]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex EmailAddress();
}
