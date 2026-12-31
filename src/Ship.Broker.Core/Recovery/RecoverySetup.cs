using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Sessions;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// Whether a signed-in person could reset a forgotten password with what they have set up, for the profiles that ask people
/// to set it up at sign-in. It's judged with the same rules recovery itself uses (<see cref="RecoveryProfile.Next"/>).
/// Nothing is asked of anyone who couldn't do it: recovery off, an account recovery never serves, methods that can't be
/// set up here, or anything that can't be read.
/// </summary>
public sealed partial class RecoverySetup(
    IOptionsMonitor<RecoveryPolicy> policy,
    IOptionsMonitor<ProfilePolicy> profilePolicy,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    IBrokerMailer mailer,
    SecurityQuestions questions,
    AuthenticatorGate authenticators,
    PushChannelAccess push,
    RecoverySetupList list,
    TimeProvider timeProvider,
    ILogger<RecoverySetup> logger)
{
    public static readonly TimeSpan ConfirmEvery = TimeSpan.FromDays(365);

    private sealed record Way(string Name, RecoveryMethodUse Use, bool Ready, bool Possible);

    /// <param name="portalSessionId">The session asking, which may have skipped already.</param>
    /// <param name="skip">Count a skip for this session, if one is left.</param>
    /// <param name="confirm">The person says what's set up is still right.</param>
    public async Task<RecoverySetupStatus> EvaluateAsync(
        ResolvedSession session, string portalSessionId, bool skip, bool confirm, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        try
        {
            var current = policy.CurrentValue;
            if (!current.Enabled || !current.AllProfiles.Any(profile => profile.RequireSetup))
            {
                return RecoverySetupStatus.NotAsked;
            }

            var candidate = await directory.FindRecoveryAccountBySidAsync(session.Account.Sid, cancellationToken);
            var match = await profiles.MatchAsync(candidate, current, cancellationToken);
            if (candidate is null || match.Profile is not { RequireSetup: true } profile)
            {
                return RecoverySetupStatus.NotAsked;
            }

            var ways = await WaysAsync(profile, candidate, session, cancellationToken);
            if (!Meets(profile, ways, way => way.Ready || way.Possible))
            {
                LogNotPossible(logger, session.Account.SamAccountName, profile.Name);
                return RecoverySetupStatus.NotAsked;
            }

            var complete = Meets(profile, ways, way => way.Ready);
            var now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
            var sessionHash = RecoverySetupList.HashSession(portalSessionId);
            var record = list.Update(session.Account.Sid, before =>
            {
                if (complete)
                {
                    // Newly complete (or confirmed) starts the year, and gives the skips back for next time.
                    return confirm || before.ConfirmedAt == 0 || before.Skips > 0 && !Stale(profile, before, now)
                        ? new RecoverySetupRecord(0, now, null)
                        : skip && Stale(profile, before, now) ? Skip(profile, before, sessionHash) : before;
                }

                return skip ? Skip(profile, before, sessionHash) : before;
            });
            if (record is null)
            {
                return RecoverySetupStatus.NotAsked;
            }

            var confirmDue = complete && Stale(profile, record, now);
            var optional = ways.Count(way => way.Use == RecoveryMethodUse.Optional);
            var needed = ways.Any(way => way.Use == RecoveryMethodUse.Required) ? profile.MinimumOptionalMethods : Math.Max(1, profile.MinimumOptionalMethods);
            return new RecoverySetupStatus(
                true,
                complete,
                confirmDue,
                Math.Max(0, profile.SetupSkips - record.Skips),
                record.SkippedSession == sessionHash,
                Math.Min(needed, optional),
                [.. ways.Where(way => way.Ready || way.Possible)
                    .Select(way => new RecoverySetupWay(way.Name, way.Use == RecoveryMethodUse.Required, way.Ready))]);
        }
#pragma warning disable CA1031 // A reminder that can't be checked never stops a sign-in.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogFailed(logger, ex, session.Account.SamAccountName);
            return RecoverySetupStatus.NotAsked;
        }
    }

    // A yearly check is put off like a set-up: its skips count from the last confirmation.
    private static bool Stale(RecoveryProfile profile, RecoverySetupRecord record, long now) =>
        profile.ReconfirmSetupYearly && record.ConfirmedAt != 0 && now - record.ConfirmedAt >= (long)ConfirmEvery.TotalSeconds;

    private static RecoverySetupRecord Skip(RecoveryProfile profile, RecoverySetupRecord before, string sessionHash) =>
        before.SkippedSession == sessionHash || before.Skips >= profile.SetupSkips
            ? before
            : before with { Skips = before.Skips + 1, SkippedSession = sessionHash };

    private static bool Meets(RecoveryProfile profile, IReadOnlyList<Way> ways, Func<Way, bool> has)
    {
        bool Has(string name) => ways.Any(way => way.Name == name && has(way));
        var email = Has(RecoverySetupMethods.Email);
        var asked = Has(RecoverySetupMethods.Questions);
        var app = Has(RecoverySetupMethods.Authenticator);
        var pushed = Has(RecoverySetupMethods.Push);
        return profile.Next(email, asked, email, asked, app, app, pushed, pushed) == RecoveryStep.Done;
    }

    private async Task<IReadOnlyList<Way>> WaysAsync(
        RecoveryProfile profile, RecoveryAccount candidate, ResolvedSession session, CancellationToken cancellationToken)
    {
        var ways = new List<Way>();
        if (profile.EmailCode != RecoveryMethodUse.Off && mailer.IsConfigured)
        {
            var editable = profilePolicy.CurrentValue.EditableAttributes.Contains(ProfileAttributes.RecoveryEmail, StringComparer.OrdinalIgnoreCase);
            ways.Add(new(RecoverySetupMethods.Email, profile.EmailCode, !string.IsNullOrWhiteSpace(candidate.RecoveryEmail), editable));
        }

        if (profile.SecurityQuestions != RecoveryMethodUse.Off)
        {
            var status = await QuestionsMineOperation.StatusAsync(questions, session, timeProvider, cancellationToken);
            if (status.Enabled)
            {
                ways.Add(new(RecoverySetupMethods.Questions, profile.SecurityQuestions, status.IsSet, true));
            }
        }

        if (profile.Authenticator != RecoveryMethodUse.Off)
        {
            var status = await authenticators.StatusAsync(session, cancellationToken);
            if (status.Enabled)
            {
                ways.Add(new(RecoverySetupMethods.Authenticator, profile.Authenticator, status.IsSet && !status.Unreadable, true));
            }
        }

        if (profile.PushCode != RecoveryMethodUse.Off && push.Usable(push.Policy).Count > 0)
        {
            var status = await push.StatusAsync(session, cancellationToken);
            ways.Add(new(RecoverySetupMethods.Push, profile.PushCode, status.Current is not null, true));
        }

        return ways;
    }

    [LoggerMessage(EventId = 6121, Level = LogLevel.Warning, Message = "{Account} isn't asked to set up recovery: the profile '{Profile}' needs methods that can't be set up here (mail, an editable recovery email, or a turned-on method is missing).")]
    private static partial void LogNotPossible(ILogger logger, string account, string profile);

    [LoggerMessage(EventId = 6122, Level = LogLevel.Error, Message = "Checking the recovery set-up of {Account} failed, so they weren't asked.")]
    private static partial void LogFailed(ILogger logger, Exception exception, string account);
}
