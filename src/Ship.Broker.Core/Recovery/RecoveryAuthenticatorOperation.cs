using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Authenticator"/>: checks a code from the account's authenticator app (or one of its recovery
/// codes), then continues like a verified emailed code (a reset token, or the next method the profile asks for). Wrong codes
/// count against the account's recovery budget, separate from sign-in (a try is reserved before the check and given back
/// only when nothing was decided). Every refusal (unknown account, a profile without authenticator apps, none set up,
/// paused, wrong code) gets the same answer, no sooner than the recovery floor. Codes are cheap to check (an HMAC, or PWM's
/// recovery code hash at a fixed 1,000 rounds), so unlike security answers they don't wait for an answer-check slot.
/// </summary>
public sealed partial class RecoveryAuthenticatorOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    RecoveryFlow flow,
    RecoveryProgress progress,
    Authenticators authenticators,
    AuthenticatorThrottle throttle,
    ITicketKey ticketKey,
    ILogger<RecoveryAuthenticatorOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage =
        "That code didn't work. Enter the newest code from your authenticator app, or one of your recovery codes; after several wrong tries, codes are refused for a while.";

    public string Name => RecoveryOperations.Authenticator;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryAuthenticatorRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            input.Code is not { Length: > 0 and <= 64 } ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // A ticket key that can't be read (event 5233) fails the request here, before a code is used up, rather than when the
        // token it earns is signed.
        _ = ticketKey.Keys;

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var (candidate, lookupFailure) = await recovery.FindCandidateAsync(directory, login, cancellationToken);
        var match = lookupFailure is null ? await profiles.MatchAsync(candidate, cancellationToken) : RecoveryMatch.Refused(lookupFailure);
        var reason = await CheckAsync(candidate, match, input.Code, cancellationToken);
        if (reason is not null)
        {
            LogRefused(logger, candidate?.Account.SamAccountName ?? login, reason);
            await recovery.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Fail(request.Id, RecoveryErrorCodes.InvalidAuthenticatorCode, InvalidCodeMessage);
        }

        var account = candidate!.Account;
        var state = progress.Record(input.PortalSessionId, account.Sid, authenticator: true);
        LogAccepted(logger, account.SamAccountName, match.Profile!.Name);
        return await flow.ContinueAsync(request, candidate, match.Profile, state, input.PortalSessionId, cancellationToken);
    }

    /// <summary>Null when the code is right, otherwise why not (for the event log).</summary>
    private async Task<string?> CheckAsync(RecoveryAccount? candidate, RecoveryMatch match, string code, CancellationToken cancellationToken)
    {
        if (match.Refusal is { } refusal)
        {
            return refusal;
        }

        var profile = match.Profile!;
        if (profile.Authenticator == RecoveryMethodUse.Off)
        {
            return $"its recovery profile '{profile.Name}' doesn't use authenticator apps";
        }

        if (await flow.AuthenticatorAsync(candidate!, profile, cancellationToken) is not { } record)
        {
            return "no usable authenticator app set up";
        }

        var account = candidate!.Account;
        var policy = authenticators.Policy;
        // Reserved before checking, so parallel requests can't all slip under the limit.
        if (!throttle.TryReserve(AuthenticatorUse.Recovery, account.Sid, policy, out var reservation))
        {
            record.Wipe();
            return "codes are paused after too many wrong ones";
        }

        AuthenticatorCheck check;
        try
        {
            check = await authenticators.CheckAsync(account, record, code, allowRecoveryCodes: true, cancellationToken);
        }
        finally
        {
            record.Wipe();
        }

        if (check is AuthenticatorCheck.Code or AuthenticatorCheck.RecoveryCode)
        {
            throttle.Reset(AuthenticatorUse.Recovery, account.Sid);
            return null;
        }

        if (check == AuthenticatorCheck.NotSaved)
        {
            // Not a wrong code, so the try isn't counted against the account.
            throttle.Release(AuthenticatorUse.Recovery, account.Sid, reservation);
            return "a right recovery code couldn't be marked used";
        }

        if (throttle.RecordFailure(AuthenticatorUse.Recovery, account.Sid, policy))
        {
            LogPaused(logger, account.SamAccountName, policy.MaxWrongCodes, (int)Math.Ceiling(policy.LockoutDuration.TotalMinutes));
        }

        return check == AuthenticatorCheck.Replayed ? "the code was already used" : "wrong code";
    }

    [LoggerMessage(EventId = 1214, Level = LogLevel.Information, Message = "Authenticator code accepted for {Account} during password recovery (recovery profile '{Profile}').")]
    private static partial void LogAccepted(ILogger logger, string account, string profile);

    [LoggerMessage(EventId = 1215, Level = LogLevel.Warning, Message = "Authenticator code refused for '{Login}' during password recovery: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string login, string reason);

    [LoggerMessage(EventId = 1207, Level = LogLevel.Warning, Message = "Authenticator codes for {Account} are refused for {Minutes} minutes after {Count} wrong ones during password recovery.")]
    private static partial void LogPaused(ILogger logger, string account, int count, int minutes);
}
