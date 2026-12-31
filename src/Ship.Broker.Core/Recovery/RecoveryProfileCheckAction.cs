using System.Globalization;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// "Check a user" on the Forgotten passwords settings: which recovery profile applies to a user with the saved settings, how
/// they'd prove who they are, and whether they have what that needs (a recovery email, security answers, an authenticator app).
/// </summary>
public sealed partial class RecoveryProfileCheckAction(
    IRecoveryDirectory directory, RecoveryProfiles profiles, RecoveryFlow flow, SecurityQuestions questions, ILogger<RecoveryProfileCheckAction> logger) : ISettingsAction
{
    public const string Key = "check-user";

    public string Section => RecoveryPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Check a user", "Shows which recovery profile applies to a user with the saved settings, and whether they can complete it.", "Username", "text");

    public async Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (LoginName.Normalize(input) is not { } login)
        {
            return new SettingsActionResult(false, "Enter a username to check.");
        }

        var candidate = await directory.FindRecoveryAccountAsync(login, cancellationToken);
        var match = await profiles.MatchAsync(candidate, cancellationToken);
        LogChecked(logger, admin.Account.SamAccountName, candidate?.Account.SamAccountName ?? login);
        if (candidate is null)
        {
            return new SettingsActionResult(false, $"There's no user {login}.");
        }

        var name = candidate.Account.SamAccountName;
        if (match.Profile is not { } profile)
        {
            return new SettingsActionResult(false, $"{name} can't use password recovery: {match.Refusal}.");
        }

        var (set, _) = await questions.ReadAsync(candidate.Account, cancellationToken);
        var answers = questions.Policy.Enabled && set is not null ? questions.Usable(set).Count : 0;
        var canUseEmail = flow.CanUseEmail(candidate, profile);
        var canUseQuestions = await flow.QuestionsAsync(candidate, profile, cancellationToken) is not null;
        var canUseAuthenticator = await flow.HasAuthenticatorAsync(candidate, profile, cancellationToken);
        var canUsePush = await flow.PushDestinationAsync(candidate, profile, cancellationToken) is not null;
        var methods = string.Join(" and ", new[]
        {
            Method(profile.EmailCode, "a code by email", null),
            Method(profile.PushCode, "a code by push notification", null),
            Method(profile.SecurityQuestions, "security questions", string.Create(CultureInfo.InvariantCulture, $"{profile.CorrectAnswersRequired} right answers needed")),
            Method(profile.Authenticator, "a code from an authenticator app", null),
        }.OfType<string>());
        var has =
            (string.IsNullOrWhiteSpace(candidate.RecoveryEmail) ? "No recovery email on file. " : "Has a recovery email. ") +
            (answers == 0 ? "No security answers set up." : string.Create(CultureInfo.InvariantCulture, $"{answers} security answers set up.")) +
            (profile.Authenticator == RecoveryMethodUse.Off ? string.Empty : canUseAuthenticator ? " Has an authenticator app." : " No authenticator app set up.") +
            (profile.PushCode == RecoveryMethodUse.Off ? string.Empty : canUsePush ? " Has a confirmed push channel." : " No push channel it can use.");
                // Done once they've proven everything they're able to: otherwise something the profile needs is missing.
        var possible = profile.Next(canUseEmail, canUseQuestions, canUseEmail, canUseQuestions, canUseAuthenticator, canUseAuthenticator, canUsePush, canUsePush) == RecoveryStep.Done;
        var summary = $"{name} uses the recovery profile '{profile.Name}': {(methods.Length == 0 ? "no methods" : methods)}. {has}" +
            (!profile.CanResetPassword ? " They can only unlock their account, not reset the password."
                : profile.CanUnlockOnly ? " They can reset the password or just unlock the account." : " They can reset the password.") +
            (possible ? string.Empty : " As things stand, they can't complete recovery.");
        return new SettingsActionResult(possible, summary);
    }

    private static string? Method(RecoveryMethodUse use, string text, string? detail) =>
        use == RecoveryMethodUse.Off ? null : $"{text} ({(use == RecoveryMethodUse.Required ? "required" : "optional")}{(detail is null ? string.Empty : ", " + detail)})";

    [LoggerMessage(EventId = 6114, Level = LogLevel.Information, Message = "Admin {Admin} checked which recovery profile applies to {Account}.")]
    private static partial void LogChecked(ILogger logger, string admin, string account);
}