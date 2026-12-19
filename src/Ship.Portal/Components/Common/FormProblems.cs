namespace Ship.Portal.Components.Common;

/// <summary>
/// What a form says when someone presses its button before everything is filled in: buttons stay enabled, each field that
/// needs fixing says why next to it, one line by the button names them, and focus moves to the first.
/// </summary>
internal static class FormProblems
{
    /// <summary>"Fix 2 fields above: Current password, New password."</summary>
    public static string Summary(IReadOnlyList<string> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        return fields.Count == 1 ? $"Fix 1 field above: {fields[0]}." : $"Fix {fields.Count} fields above: {string.Join(", ", fields)}.";
    }

    /// <summary>What's wrong with a new password, or null when every rule is met (the second entry is checked separately).</summary>
    public static string? NewPassword(PasswordCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        if (check.Policy is null)
        {
            return "We can't check new passwords right now. Try again in a minute.";
        }

        if (string.IsNullOrEmpty(check.Password))
        {
            return "Choose a new password.";
        }

        if (!Ship.Core.Passwords.PasswordRules.AllMet(check.Rules.Where(rule => rule.Description != PasswordCheck.MatchRule)))
        {
            return "It doesn't meet all the rules below yet.";
        }

        return !check.QualityWarnsOnly && check.Refused.Any(PasswordCheck.Blocks) ? "Choose a different one. The list below says why." : null;
    }

    /// <summary>What's wrong with the second entry of a new password, or null when it matches.</summary>
    public static string? ConfirmPassword(PasswordCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        if (!check.AsksTwice)
        {
            return null;
        }

        if (string.IsNullOrEmpty(check.Confirm))
        {
            return "Type the new password again.";
        }

        return check.Confirm == check.Password ? null : "The two passwords don't match.";
    }
}
