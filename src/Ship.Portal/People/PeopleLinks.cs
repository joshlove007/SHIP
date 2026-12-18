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

    /// <summary>The digits (and a leading +) of a phone number; spaces, dashes and brackets are only for reading.</summary>
    public static string? Tel(string value)
    {
        var dialable = new string([.. value.Where(c => char.IsAsciiDigit(c) || c is '+' or '*' or '#')]);
        return dialable.Count(char.IsAsciiDigit) >= 3 && dialable.LastIndexOf('+') <= 0 ? $"tel:{dialable}" : null;
    }

    public static string IconOf(PersonFieldKind kind) => kind switch
    {
        PersonFieldKind.Email => Icons.Material.Outlined.Email,
        PersonFieldKind.Phone => Icons.Material.Outlined.Phone,
        _ => Icons.Material.Outlined.Info,
    };

    [GeneratedRegex(@"\A[^\s@<>()\[\]\\,;:""?#&%/]+@[^\s@<>()\[\]\\,;:""?#&%/]+\.[^\s@<>()\[\]\\,;:""?#&%/]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex EmailAddress();
}
