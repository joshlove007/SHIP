using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.SignInVerify"/>: finishes a sign-in that is waiting for a code. For an account with an
/// authenticator, a current code (each works once) or an unused recovery code; for one that had to set one up, a code from
/// the new secret, which is then stored and its recovery codes returned once. Wrong codes count against the account's
/// sign-in budget and the challenge's own.
/// </summary>
public sealed partial class AuthenticatorSignInVerifyOperation(
    SignInChallenges challenges,
    Authenticators authenticators,
    AuthenticatorThrottle throttle,
    SignInSecondStep secondStep,
    PendingSetups setups,
    IAccountDirectory directory,
    SecurityNotices notices,
    ITicketKey ticketKey,
    ILogger<AuthenticatorSignInVerifyOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Enter the newest code from your authenticator app, or one of your recovery codes.";

    public string Name => AuthenticatorOperations.SignInVerify;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AuthenticatorSignInRequest>(request, out var input) ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            input.Code is not { Length: > 0 and <= 64 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // A ticket key that can't be read (event 5233) fails the request here, before a code is used up or an authenticator
        // set up while signing in is saved, rather than after with nothing to show for it.
        _ = ticketKey.Keys;

        if (challenges.Find(input.Challenge, input.PortalSessionId) is not { } pending)
        {
            LogRefused(logger, "(unknown)", "the sign-in waiting for a code is unknown, expired or from another browser session");
            return Expired(request);
        }

        var account = await directory.FindBySidAsync(pending.Sid, cancellationToken);
        AuditScope.AddTarget(null, pending.Sid);
        if (account is not null)
        {
            // Its password (or Microsoft sign-in) was proven to start this sign-in.
            AuditScope.SetActor(account);
        }

        if (account is null || !AccountPolicy.CanSignIn(account))
        {
            challenges.Complete(input.Challenge, pending);
            LogRefused(logger, pending.SamAccountName, "the account can no longer sign in");
            return Expired(request);
        }

        var policy = authenticators.Policy;
        if (!policy.Enabled)
        {
            // Turned off while this sign-in waited: the password (or Entra) already counted, as it would now.
            challenges.Complete(input.Challenge, pending);
            return secondStep.Ticket(request, account, input.PortalSessionId, pending.Method, pending.SignedInAt, pending.ProvenMfa);
        }

        if (!throttle.TryReserve(AuthenticatorUse.SignIn, account.Sid, policy, out var reservation))
        {
            LogRefused(logger, account.SamAccountName, "codes are paused after too many wrong ones");
            return InvalidCode(request);
        }

        return pending.Setup
            ? await FinishSetupAsync(request, input, pending, account, policy, reservation, cancellationToken)
            : await FinishCodeAsync(request, input, pending, account, policy, reservation, cancellationToken);
    }

    private async Task<BrokerResponse> FinishCodeAsync(
        BrokerRequest request, AuthenticatorSignInRequest input, SignInChallenges.Pending pending, DirectoryAccount account, AuthenticatorPolicy policy,
        long reservation, CancellationToken cancellationToken)
    {
        var stored = await authenticators.ReadAsync(account, cancellationToken);
        if (stored.Record is not { } record)
        {
            // Nothing was checked, so the try doesn't count.
            throttle.Release(AuthenticatorUse.SignIn, account.Sid, reservation);
            // Removed (or damaged) while this sign-in waited: start over, which decides afresh.
            challenges.Complete(input.Challenge, pending);
            LogRefused(logger, account.SamAccountName, "the authenticator was removed or can't be read any more");
            return stored.Unreadable ? SignInSecondStep.Unavailable(request) : Expired(request);
        }

        AuthenticatorCheck check;
        try
        {
            check = await authenticators.CheckAsync(account, record, input.Code, allowRecoveryCodes: true, cancellationToken);
        }
        finally
        {
            record.Wipe();
        }

        switch (check)
        {
            case AuthenticatorCheck.Code:
            case AuthenticatorCheck.RecoveryCode:
                throttle.Reset(AuthenticatorUse.SignIn, account.Sid);
                challenges.Complete(input.Challenge, pending);
                if (check == AuthenticatorCheck.RecoveryCode)
                {
                    LogRecoveryCodeUsed(logger, account.SamAccountName, record.RecoveryCodesLeft - 1);
                }
                else
                {
                    LogSignedIn(logger, account.SamAccountName);
                }

                return secondStep.Ticket(request, account, input.PortalSessionId, pending.Method, pending.SignedInAt, pending.ProvenMfa,
                    authenticatorConfirmed: true, justProven: pending.JustProven);
            case AuthenticatorCheck.NotSaved:
                // A right code that couldn't be used isn't a wrong one.
                throttle.Release(AuthenticatorUse.SignIn, account.Sid, reservation);
                LogRefused(logger, account.SamAccountName, "a recovery code was right but couldn't be marked used, so it wasn't accepted");
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.NotSaved, "That recovery code couldn't be used right now. Try a code from your authenticator app, or ask your administrator.");
            default:
                return Wrong(request, input, pending, account, policy, check == AuthenticatorCheck.Replayed ? "the code was already used" : "wrong code");
        }
    }

    private async Task<BrokerResponse> FinishSetupAsync(
        BrokerRequest request, AuthenticatorSignInRequest input, SignInChallenges.Pending pending, DirectoryAccount account, AuthenticatorPolicy policy,
        long reservation, CancellationToken cancellationToken)
    {
        if (challenges.SetupSecretCopy(input.Challenge, pending) is not { } secret)
        {
            return Wrong(request, input, pending, account, policy, "a code was sent before the set-up started");
        }

        AuthenticatorRecord record;
        IReadOnlyList<string> codes;
        try
        {
            if (authenticators.CheckCode(account, secret, input.Code) != AuthenticatorCheck.Code)
            {
                return Wrong(request, input, pending, account, policy, "the code doesn't match the new secret");
            }

            (record, codes) = authenticators.Create(account, secret);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(secret);
        }

        // Only ever the first one: with just a password, this sign-in may not replace one set up meanwhile from another browser.
        var outcome = await authenticators.SaveIfUnchangedAsync(account, record, account, expected: null, cancellationToken);
        record.Wipe();
        if (outcome is null)
        {
            throttle.Release(AuthenticatorUse.SignIn, account.Sid, reservation);
            challenges.Complete(input.Challenge, pending);
            LogRefused(logger, account.SamAccountName, "an authenticator was set up meanwhile, so this set-up can't replace it");
            return Expired(request);
        }

        if (outcome != AuthenticatorWriteOutcome.Written)
        {
            throttle.Release(AuthenticatorUse.SignIn, account.Sid, reservation);
            LogRefused(logger, account.SamAccountName, outcome == AuthenticatorWriteOutcome.Denied ? "the new authenticator couldn't be stored (access denied)" : "the new authenticator couldn't be stored");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.NotSaved, "Your authenticator app couldn't be saved. Try again, or ask your administrator for help.");
        }

        throttle.Reset(AuthenticatorUse.SignIn, account.Sid);
        challenges.Complete(input.Challenge, pending);
        challenges.ForgetSetupsFor(account.Sid);
        setups.RemoveAll(account.Sid);
        LogSetUpAtSignIn(logger, account.SamAccountName, authenticators.Policy.Storage, record.Format);
        notices.ByOwner(SecurityEvent.AuthenticatorAdded, account, request);
        return secondStep.Ticket(request, account, input.PortalSessionId, pending.Method, pending.SignedInAt, pending.ProvenMfa, codes,
            authenticatorConfirmed: true, justProven: pending.JustProven);
    }

    private BrokerResponse Wrong(
        BrokerRequest request, AuthenticatorSignInRequest input, SignInChallenges.Pending pending, DirectoryAccount account, AuthenticatorPolicy policy, string reason)
    {
        if (throttle.RecordFailure(AuthenticatorUse.SignIn, account.Sid, policy))
        {
            LogPaused(logger, account.SamAccountName, policy.MaxWrongCodes, (int)Math.Ceiling(policy.LockoutDuration.TotalMinutes), "signing in");
        }

        var exhausted = challenges.RecordWrongAttempt(input.Challenge, pending);
        LogRefused(logger, account.SamAccountName, reason + (exhausted ? "; that was the last try for this sign-in" : string.Empty));
        return exhausted ? Expired(request) : InvalidCode(request);
    }

    private static BrokerResponse InvalidCode(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.InvalidCode, InvalidCodeMessage);

    private static BrokerResponse Expired(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.ChallengeExpired, "That sign-in has expired. Sign in again.");

    [LoggerMessage(EventId = 1201, Level = LogLevel.Information, Message = "Sign-in finished with an authenticator code for {Account}.")]
    private static partial void LogSignedIn(ILogger logger, string account);

    [LoggerMessage(EventId = 1202, Level = LogLevel.Warning, Message = "Sign-in with an authenticator code refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 1207, Level = LogLevel.Warning, Message = "Authenticator codes for {Account} are refused for {Minutes} minutes after {Count} wrong ones ({Use}).")]
    private static partial void LogPaused(ILogger logger, string account, int count, int minutes, string use);

    [LoggerMessage(EventId = 1209, Level = LogLevel.Information, Message = "Sign-in finished with a recovery code for {Account}; {Left} recovery codes are left.")]
    private static partial void LogRecoveryCodeUsed(ILogger logger, string account, int left);

    [LoggerMessage(EventId = 1211, Level = LogLevel.Information, Message = "{Account} set up an authenticator app while signing in (stored in {Storage}, {Format} format).")]
    private static partial void LogSetUpAtSignIn(ILogger logger, string account, AuthenticatorStorage storage, OtpFormat format);
}
