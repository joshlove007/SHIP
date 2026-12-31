using System.Globalization;
using System.Text;

namespace Ship.Core.Naming;

/// <summary>
/// Builds the directory names for a new account from the person's name, the way the PWM registration
/// form did in the browser (first.last logins, "First M. Last" display names), but on the server so a
/// registrant can't choose their own login, email or display name.
/// </summary>
public sealed class AccountNameGenerator
{
    public const int SamAccountNameMaxLength = 20;

    private readonly string _upnSuffix;

    public AccountNameGenerator(string upnSuffix)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(upnSuffix);
        _upnSuffix = upnSuffix.Trim().TrimStart('@').ToLowerInvariant();
    }

    /// <param name="uniquenessIndex">0 for the plain name; 1, 2, ... add a number to resolve collisions.</param>
    public GeneratedAccountNames Generate(string givenName, string? initials, string surname, int uniquenessIndex = 0)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(uniquenessIndex);

        var first = CleanDisplayPart(givenName);
        var last = CleanDisplayPart(surname);
        if (first.Length == 0 || last.Length == 0)
        {
            throw new ArgumentException("Both a first and a last name are required.");
        }

        var middle = CleanDisplayPart(initials).TrimEnd('.');
        var displayName = middle.Length > 0 ? $"{first} {middle}. {last}" : $"{first} {last}";

        var firstLogin = ToLoginPart(first);
        var lastLogin = ToLoginPart(last);
        if (firstLogin.Length == 0 || lastLogin.Length == 0)
        {
            throw new ArgumentException("The name doesn't contain any letters or digits that can be used for a login.");
        }

        var suffix = uniquenessIndex == 0 ? string.Empty : uniquenessIndex.ToString(CultureInfo.InvariantCulture);
        var login = $"{firstLogin}.{lastLogin}";
        var sam = login[..Math.Min(login.Length, SamAccountNameMaxLength - suffix.Length)].TrimEnd('.') + suffix;
        var principal = $"{login}{suffix}@{_upnSuffix}";

        return new GeneratedAccountNames(
            SamAccountName: sam,
            UserPrincipalName: principal,
            Mail: principal,
            DisplayName: displayName,
            CommonName: uniquenessIndex == 0 ? displayName : $"{displayName} {suffix}");
    }

    private static string CleanDisplayPart(string? value) =>
        string.Join(' ', (value ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    // Lowercase ASCII letters and digits only: accents are folded (José -> jose) and spaces, apostrophes
    // and hyphens are dropped, matching the old behaviour for plain names while staying valid in
    // sAMAccountName and in an email address.
    /// <summary>A name as part of a login: lowercase ASCII letters and digits only.</summary>
    public static string ToLoginPart(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (var c in value.Normalize(NormalizationForm.FormD))
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.NonSpacingMark)
            {
                continue;
            }

            var lower = char.ToLowerInvariant(c);
            if (lower is (>= 'a' and <= 'z') or (>= '0' and <= '9'))
            {
                builder.Append(lower);
            }
            else
            {
                // Letters that don't split into a plain letter and an accent.
                builder.Append(lower switch
                {
                    'ø' => "o",
                    'ł' => "l",
                    'ß' => "ss",
                    'æ' => "ae",
                    'đ' => "d",
                    'þ' => "th",
                    _ => string.Empty,
                });
            }
        }

        return builder.ToString();
    }
}

public sealed record GeneratedAccountNames(
    string SamAccountName,
    string UserPrincipalName,
    string Mail,
    string DisplayName,
    string CommonName);
