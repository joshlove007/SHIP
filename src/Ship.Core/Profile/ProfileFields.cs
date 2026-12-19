using System.Text.RegularExpressions;
using Ship.Channel;

namespace Ship.Core.Profile;

public enum ProfileFieldKind
{
    Email,
    Phone,
}

/// <summary>An attribute users may edit on their own entry, with the rules its value has to follow.</summary>
public sealed record ProfileField(string Attribute, string Label, ProfileFieldKind Kind, int MaxLength);

/// <summary>A checked value: <see cref="Value"/> is what gets written (null clears the attribute), or <see cref="Error"/> says why not.</summary>
public sealed record ProfileFieldCheck(bool IsValid, string? Value, string? Error);

/// <summary>
/// The profile attributes SHIP knows how to validate. The broker's policy decides which of them users may edit; an
/// attribute that isn't listed here can't be made editable, because nothing would check what gets written to it.
/// Portal and broker use the same rules, so the form and the broker agree.
/// </summary>
public static partial class ProfileFields
{
    public const int MaxEmailLength = 254;
    public const int MaxPhoneLength = 32;
    private const int MaxEmailLocalPartLength = 64;
    private const int MinPhoneDigits = 7;
    private const int MaxPhoneDigits = 15;

    public static IReadOnlyList<ProfileField> All { get; } =
    [
        new(ProfileAttributes.RecoveryEmail, "Recovery email", ProfileFieldKind.Email, MaxEmailLength),
        new(ProfileAttributes.Mobile, "Mobile phone", ProfileFieldKind.Phone, MaxPhoneLength),
    ];

    /// <summary>The known field for an attribute name (any case), or null.</summary>
    public static ProfileField? Find(string? attribute) =>
        All.FirstOrDefault(field => string.Equals(field.Attribute, attribute, StringComparison.OrdinalIgnoreCase));

    /// <summary>Trims the value and checks it. Empty means "clear this attribute" and is always allowed.</summary>
    /// <param name="ownDomains">
    /// The organization's own mail domains (for example the user's sign-in name suffix). A recovery email there is refused,
    /// because it's no use when the person can't sign in.
    /// </param>
    public static ProfileFieldCheck Check(ProfileField field, string? value, IEnumerable<string?>? ownDomains = null)
    {
        ArgumentNullException.ThrowIfNull(field);
        var trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return new(true, null, null);
        }

        if (trimmed.Length > field.MaxLength)
        {
            return new(false, null, $"{field.Label} can be at most {field.MaxLength} characters.");
        }

        return field.Kind switch
        {
            ProfileFieldKind.Email when !IsEmail(trimmed) => new(false, null, "Enter an email address like name@example.com."),
            ProfileFieldKind.Email when field.Attribute == ProfileAttributes.RecoveryEmail && OwnDomainError(trimmed, ownDomains) is { } error =>
                new(false, null, error),
            ProfileFieldKind.Email => new(true, trimmed, null),
            ProfileFieldKind.Phone => NormalizePhone(trimmed) is { } phone
                ? new(true, phone, null)
                : new(false, null, $"Enter a phone number with {MinPhoneDigits} to {MaxPhoneDigits} digits, for example +1 555 010 0100."),
            _ => new(false, null, $"{field.Label} can't be edited."),
        };
    }

    /// <summary>
    /// Why <paramref name="email"/> can't be a recovery address, or null: it's at one of <paramref name="ownDomains"/>
    /// (compared without case; a leading @ is ignored).
    /// </summary>
    public static string? OwnDomainError(string email, IEnumerable<string?>? ownDomains)
    {
        ArgumentNullException.ThrowIfNull(email);
        var domain = email[(email.LastIndexOf('@') + 1)..];
        var match = ownDomains?
            .Select(own => own?.Trim().TrimStart('@'))
            .FirstOrDefault(own => !string.IsNullOrEmpty(own) && string.Equals(domain, own, StringComparison.OrdinalIgnoreCase));
        return match is null ? null : $"Use a personal address, not an @{match.ToLowerInvariant()} one: you'll need it when you can't sign in.";
    }

    /// <summary>The part after the last @ of a sign-in name like name@example.com, or null.</summary>
    public static string? DomainOf(string? userPrincipalName) =>
        userPrincipalName?.LastIndexOf('@') is > 0 and var at && at < userPrincipalName.Length - 1 ? userPrincipalName[(at + 1)..] : null;

    /// <summary>Whether <paramref name="value"/> is an email address SHIP would save as a recovery email (length and form, not the domain).</summary>
    public static bool IsEmailAddress(string? value) => value is { Length: > 0 and <= MaxEmailLength } && IsEmail(value);

    private static bool IsEmail(string value)
    {
        var at = value.LastIndexOf('@');
        return at is > 0 and <= MaxEmailLocalPartLength && EmailPattern().IsMatch(value);
    }

    /// <summary>Digits with optional spaces, dots, dashes, brackets and a leading plus; runs of spaces become one.</summary>
    private static string? NormalizePhone(string value)
    {
        if (!PhonePattern().IsMatch(value))
        {
            return null;
        }

        var digits = value.Count(char.IsAsciiDigit);
        return digits is >= MinPhoneDigits and <= MaxPhoneDigits ? Spaces().Replace(value, " ") : null;
    }

    // The HTML standard's "valid email address", but with a dot required in the domain so typos like name@gmail are caught.
    [GeneratedRegex(@"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$", RegexOptions.CultureInvariant)]
    private static partial Regex EmailPattern();

    [GeneratedRegex(@"^\+?[0-9(][0-9 ().-]*[0-9]$", RegexOptions.CultureInvariant)]
    private static partial Regex PhonePattern();

    [GeneratedRegex(" {2,}", RegexOptions.CultureInvariant)]
    private static partial Regex Spaces();
}
