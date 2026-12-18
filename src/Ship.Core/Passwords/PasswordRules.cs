using System.Globalization;
using System.Text;
using Ship.Channel;

namespace Ship.Core.Passwords;

public sealed record PasswordRuleResult(string Description, bool IsMet);

/// <summary>
/// Checks a new password against the domain's rules the way Windows does, so the portal can show a live checklist.
/// History and minimum age can only be checked by the domain controller; the checklist mentions them but the DC decides.
/// </summary>
public static class PasswordRules
{
    // Windows splits the display name on these characters; parts shorter than three characters are ignored.
    private static readonly char[] DisplayNameDelimiters = [',', '.', '-', '_', ' ', '#', '\t'];

    public static IReadOnlyList<PasswordRuleResult> Evaluate(PasswordPolicy policy, string? password, string? samAccountName, string? displayName)
    {
        ArgumentNullException.ThrowIfNull(policy);
        password ??= string.Empty;
        var results = new List<PasswordRuleResult>();

        if (policy.MinimumLength > 0)
        {
            results.Add(new($"At least {policy.MinimumLength} characters", password.Length >= policy.MinimumLength));
        }

        if (policy.ComplexityRequired)
        {
            var categories = CountCategories(password);
            results.Add(new("At least 3 of: uppercase, lowercase, digit, symbol", categories >= 3));
            // Only judge this when the real account names are known (signed in); otherwise the DC checks it on submit.
            if (!string.IsNullOrEmpty(samAccountName) || !string.IsNullOrEmpty(displayName))
            {
                results.Add(new("Doesn't contain your username or parts of your name", !ContainsAccountName(password, samAccountName, displayName)));
            }
        }

        return results;
    }

    public static bool AllMet(IEnumerable<PasswordRuleResult> results) => results.All(result => result.IsMet);

    // Windows' list of special characters. Anything else (for example currency symbols like € or £) counts for nothing.
    private const string SpecialCharacters = "~!@#$%^&*_-+=`|\\(){}[]:;\"'<>,.?/";

    /// <summary>
    /// Windows' five categories: uppercase and lowercase letters, base 10 digits, its list of special characters, and
    /// letters that have no case (for example many Asian scripts).
    /// </summary>
    internal static int CountCategories(string password)
    {
        bool upper = false, lower = false, digit = false, symbol = false, other = false;
        foreach (var rune in password.EnumerateRunes())
        {
            if (rune.Value is >= '0' and <= '9')
            {
                digit = true;
                continue;
            }

            if (rune.IsAscii && SpecialCharacters.Contains((char)rune.Value, StringComparison.Ordinal))
            {
                symbol = true;
                continue;
            }

            switch (Rune.GetUnicodeCategory(rune))
            {
                case UnicodeCategory.UppercaseLetter:
                    upper = true;
                    break;
                case UnicodeCategory.LowercaseLetter:
                    lower = true;
                    break;
                case UnicodeCategory.OtherLetter or UnicodeCategory.ModifierLetter or UnicodeCategory.TitlecaseLetter:
                    other = true;
                    break;
            }
        }

        return (upper ? 1 : 0) + (lower ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0) + (other ? 1 : 0);
    }

    internal static bool ContainsAccountName(string password, string? samAccountName, string? displayName)
    {
        if (samAccountName is { Length: >= 3 } sam && password.Contains(sam, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return (displayName ?? string.Empty)
            .Split(DisplayNameDelimiters, StringSplitOptions.RemoveEmptyEntries)
            .Any(part => part.Length >= 3 && password.Contains(part, StringComparison.OrdinalIgnoreCase));
    }
}
