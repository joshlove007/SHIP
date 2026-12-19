using System.Globalization;
using System.Text;
using Ship.Channel;

namespace Ship.Core.Passwords;

/// <summary>One line of the password checklist.</summary>
/// <param name="Code">For SHIP's own rules (the broker policy's PasswordRules), the matching <see cref="PasswordProblemCodes"/> value; null for the domain's.</param>
/// <param name="Blocking">False for a rule that only warns (SHIP's rules on an admin reset when the policy only warns).</param>
public sealed record PasswordRuleResult(string Description, bool IsMet, string? Code = null, bool Blocking = true);

/// <summary>
/// Checks a new password against the domain's rules the way Windows does, so the portal can show a live checklist, and
/// against SHIP's own rules when the broker sends them (<see cref="PasswordPolicy.Quality"/>). History and minimum age can
/// only be checked by the domain controller, and banned words and breached passwords only by the broker; the checklist
/// mentions them but they decide.
/// </summary>
public static class PasswordRules
{
    // Windows splits the display name on these characters; parts shorter than three characters are ignored.
    private static readonly char[] DisplayNameDelimiters = [',', '.', '-', '_', ' ', '#', '\t'];

    /// <param name="qualityWarnsOnly">
    /// SHIP's own rules only warn (an admin reset when the policy says so): they're listed separately and don't block.
    /// </param>
    public static IReadOnlyList<PasswordRuleResult> Evaluate(
        PasswordPolicy policy, string? password, string? samAccountName, string? displayName, bool qualityWarnsOnly = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        password ??= string.Empty;
        var results = new List<PasswordRuleResult>();
        var quality = policy.Quality;
        var namesKnown = !string.IsNullOrEmpty(samAccountName) || !string.IsNullOrEmpty(displayName);

        // One length rule, the stricter minimum. When SHIP's longer minimum only warns, the line also says what's required,
        // and it blocks only below the domain's minimum.
        var shipLength = quality?.MinimumLength ?? 0;
        if (shipLength > policy.MinimumLength)
        {
            results.Add(new(
                qualityWarnsOnly && policy.MinimumLength > 0 ? $"At least {shipLength} characters ({policy.MinimumLength} required)" : $"At least {shipLength} characters",
                password.Length >= shipLength, PasswordProblemCodes.TooShort, !qualityWarnsOnly || password.Length < policy.MinimumLength));
        }
        else if (policy.MinimumLength > 0)
        {
            results.Add(new($"At least {policy.MinimumLength} characters", password.Length >= policy.MinimumLength));
        }

        var windowsNames = namesKnown && !ContainsAccountName(password, samAccountName, displayName);
        var shipNames = !namesKnown || PasswordWords.FindAny(password, PasswordWords.NameParts(samAccountName, displayName)) is null;
        var shipNamesRule = quality?.RejectsAccountNames == true && namesKnown;
        if (policy.ComplexityRequired)
        {
            var categories = CountCategories(password);
            results.Add(new("At least 3 of: uppercase, lowercase, digit, symbol", categories >= 3));
            // Only judge this when the real account names are known (signed in); otherwise the DC checks it on submit.
            // SHIP's names rule, when on, covers it too and takes its place, so the list has one names rule.
            if (namesKnown && !shipNamesRule)
            {
                results.Add(new("Doesn't contain your username or parts of your name", windowsNames));
            }
        }

        if (shipNamesRule)
        {
            // When SHIP's rule only warns, the line still blocks for what the domain itself refuses.
            var windowsMet = !policy.ComplexityRequired || windowsNames;
            results.Add(qualityWarnsOnly
                ? new("Doesn't contain your username or name, even with look-alikes like 0 for o", shipNames && windowsMet, PasswordProblemCodes.AccountName, Blocking: !windowsMet)
                : new("Doesn't contain your username or parts of your name", shipNames && windowsMet, PasswordProblemCodes.AccountName));
        }

        if (quality is null)
        {
            return results;
        }

        if (quality.MaxCharacterRun > 0)
        {
            var run = quality.MaxCharacterRun + 1;
            results.Add(new(
                $"No more than {quality.MaxCharacterRun} repeated or consecutive characters in a row, like {new string('a', run)} or {"abcdefghijklmnopqrstuvwxyz"[..Math.Min(run, 26)]}",
                PasswordWords.LongestRun(password) <= quality.MaxCharacterRun, PasswordProblemCodes.CharacterRun, !qualityWarnsOnly));
        }

        if (quality.RejectsSeasonsWithYears)
        {
            results.Add(new("Isn't a season or month with a year, like Summer2025", !PasswordWords.ContainsSeasonAndYear(password),
                PasswordProblemCodes.SeasonAndYear, !qualityWarnsOnly));
        }

        if (quality.MinimumStrength > 0)
        {
            var score = PasswordStrength.Estimate(password, [samAccountName, displayName]).Score;
            results.Add(new($"Strength at least \"{PasswordStrength.Label(quality.MinimumStrength)}\"", score >= quality.MinimumStrength,
                PasswordProblemCodes.TooWeak, !qualityWarnsOnly));
        }

        return results;
    }

    public static bool AllMet(IEnumerable<PasswordRuleResult> results) => results.All(result => result.IsMet || !result.Blocking);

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
