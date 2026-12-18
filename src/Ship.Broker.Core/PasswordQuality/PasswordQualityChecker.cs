using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// SHIP's own password rules (<see cref="PasswordRulesPolicy"/>), checked on the broker before a new password goes to the
/// directory. Every place a new password is chosen uses it: changing a password, a forgotten password, registration and
/// admin resets, and any later flow that sets one. The domain's own rules still apply afterwards.
/// </summary>
/// <remarks>
/// When the PasswordRules section can't be used, no new password is accepted (<see cref="PasswordQualityVerdict.Unavailable"/>):
/// the admin asked for rules SHIP can't apply, and accepting passwords without them would fail open. Signing in is unaffected.
/// </remarks>
public sealed partial class PasswordQualityChecker(
    IOptionsMonitor<PasswordRulesPolicy> policy, BreachedPasswords breaches, ILogger<PasswordQualityChecker> logger)
{
    public const string UnavailableMessage =
        "New passwords can't be set right now because SHIP's password rules can't be read. Try again later, or ask an administrator.";

    /// <summary>The rules as they apply now, or null when the section can't be used.</summary>
    public PasswordRulesPolicy? Rules => policy.CurrentOrNull();

    /// <summary>Like <see cref="Rules"/>, but logs (event 1301) that a new password for <paramref name="account"/> is refused when they can't be used.</summary>
    public PasswordRulesPolicy? RulesFor(string account, string flow)
    {
        var rules = Rules;
        if (rules is null)
        {
            LogRulesUnavailable(logger, account, flow);
        }

        return rules;
    }

    /// <summary>Checks <paramref name="password"/> against the rules as they apply now.</summary>
    /// <param name="flow">Where the password is being set, for the event log ("password change", "registration").</param>
    public Task<PasswordQualityVerdict> CheckAsync(string password, PasswordOwner owner, string flow, CancellationToken cancellationToken) =>
        CheckAsync(Rules, password, owner, flow, cancellationToken);

    /// <summary>Checks <paramref name="password"/> against <paramref name="rules"/>, a copy the caller already read (null when they can't be used).</summary>
    public async Task<PasswordQualityVerdict> CheckAsync(
        PasswordRulesPolicy? rules, string password, PasswordOwner owner, string flow, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(owner);
        if (rules is null)
        {
            LogRulesUnavailable(logger, owner.Label, flow);
            return PasswordQualityVerdict.Unavailable;
        }

        if (!rules.HasRules)
        {
            return PasswordQualityVerdict.Allowed;
        }

        var problems = Evaluate(rules, password, owner);
        if (rules.BreachCheck != BreachCheckMode.Off)
        {
            var lookup = await breaches.LookupAsync(password, rules, cancellationToken);
            if (lookup.Count is { } seen)
            {
                if (seen >= rules.BreachThreshold)
                {
                    problems.Add(new(PasswordProblemCodes.Breached,
                        "This password has appeared in a known data breach, so attackers try it early."));
                }
            }
            else
            {
                var refuse = rules.WhenBreachCheckFails == BreachCheckFailure.Refuse;
                LogBreachCheckFailed(logger, owner.Label, flow, lookup.Failure ?? "unknown", refuse ? "refused, as the policy says" : "allowed without it, as the policy says");
                if (refuse)
                {
                    problems.Add(new(PasswordProblemCodes.BreachCheckUnavailable,
                        "SHIP couldn't check it against known data breaches just now. Try again in a few minutes."));
                }
            }
        }

        if (problems.Count == 0)
        {
            return PasswordQualityVerdict.Allowed;
        }

        var verdict = new PasswordQualityVerdict(false, problems);
        LogBreaksRules(logger, owner.Label, flow, verdict.Codes);
        return verdict;
    }

    /// <summary>The rules that need nothing but the password and the names, in the order the portal's checklist lists them.</summary>
    internal static List<PasswordProblem> Evaluate(PasswordRulesPolicy rules, string password, PasswordOwner owner)
    {
        var problems = new List<PasswordProblem>();
        if (rules.MinimumLength > 0 && password.Length < rules.MinimumLength)
        {
            problems.Add(new(PasswordProblemCodes.TooShort, string.Create(CultureInfo.InvariantCulture, $"Use at least {rules.MinimumLength} characters.")));
        }

        if (rules.RejectAccountNames && PasswordWords.FindAny(password, owner.NameParts) is not null)
        {
            problems.Add(new(PasswordProblemCodes.AccountName,
                "Leave out the username and names on the account, also written with look-alikes like 0 for o."));
        }

        if (rules.MaxCharacterRun > 0 && PasswordWords.LongestRun(password) > rules.MaxCharacterRun)
        {
            problems.Add(new(PasswordProblemCodes.CharacterRun, string.Create(CultureInfo.InvariantCulture,
                $"Avoid more than {rules.MaxCharacterRun} repeated or consecutive characters in a row, like aaaa or 1234.")));
        }

        if (rules.RejectSeasonsWithYears && PasswordWords.ContainsSeasonAndYear(password))
        {
            problems.Add(new(PasswordProblemCodes.SeasonAndYear, "Avoid a season or month with a year, like Summer2025."));
        }

        if (rules.MinimumStrength != PasswordStrengthRequirement.Off &&
            PasswordStrength.Estimate(password, owner.StrengthInputs).Score < (int)rules.MinimumStrength)
        {
            problems.Add(new(PasswordProblemCodes.TooWeak,
                $"Make it harder to guess: the strength meter needs to show at least \"{PasswordStrength.Label((int)rules.MinimumStrength)}\"."));
        }

        if (rules.BannedWords.Count > 0 && PasswordWords.FindAny(password, rules.NormalizedBannedWords) is not null)
        {
            problems.Add(new(PasswordProblemCodes.BannedWord,
                "It contains a word your organization doesn't allow in passwords, such as its name or a product."));
        }

        return problems;
    }

    [LoggerMessage(EventId = 1300, Level = LogLevel.Information, Message = "New password for {Account} breaks the password rules ({Flow}): {Problems}.")]
    private static partial void LogBreaksRules(ILogger logger, string account, string flow, string problems);

    [LoggerMessage(EventId = 1301, Level = LogLevel.Error, Message = "New password for {Account} refused ({Flow}): the PasswordRules section of policy.json can't be used, so no new password is accepted until it's fixed.")]
    private static partial void LogRulesUnavailable(ILogger logger, string account, string flow);

    [LoggerMessage(EventId = 1302, Level = LogLevel.Warning, Message = "The breached-password check couldn't be done for {Account} ({Flow}): {Reason}. The password was {Outcome}.")]
    private static partial void LogBreachCheckFailed(ILogger logger, string account, string flow, string reason, string outcome);
}
