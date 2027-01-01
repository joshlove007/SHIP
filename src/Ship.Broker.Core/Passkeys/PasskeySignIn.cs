using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;
using Ship.WebAuthn;

namespace Ship.Broker.Core.Passkeys;

/// <summary>
/// <see cref="PasskeyOperations.SignInBegin"/>: for a sign-in waiting for a code that offers a passkey, a new passkey request
/// for the browser. Each one is checked once; asking again replaces it. Nothing here counts as a try.
/// </summary>
public sealed partial class PasskeySignInBeginOperation(
    SignInChallenges challenges, Passkeys passkeys, IAccountDirectory directory, ILogger<PasskeySignInBeginOperation> logger) : IBrokerOperation
{
    public string Name => PasskeyOperations.SignInBegin;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AuthenticatorChallengeRequest>(request, out var input) || !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (challenges.Find(input.Challenge, input.PortalSessionId) is not { } pending)
        {
            return PasskeySignIn.Expired(request);
        }

        if (!pending.Passkey)
        {
            return PasskeySignIn.NotOffered(request);
        }

        AuditScope.AddTarget(null, pending.Sid);
        if (await directory.FindBySidAsync(pending.Sid, cancellationToken) is not { } account || !AccountPolicy.CanSignIn(account))
        {
            challenges.Complete(input.Challenge, pending);
            return PasskeySignIn.Expired(request);
        }

        if (await passkeys.ForSignInAsync(account, cancellationToken) is not { Usable.Count: > 0 } usable)
        {
            LogNone(logger, account.SamAccountName);
            return PasskeySignIn.NotOffered(request);
        }

        var start = PasskeyAssertion.Begin(usable.Site, usable.Usable);
        return challenges.SetPasskeyStart(input.Challenge, pending, start)
            ? BrokerResponse.Ok(request.Id, new PasskeySetup(start.OptionsJson))
            : PasskeySignIn.Expired(request);
    }

    [LoggerMessage(EventId = 7808, Level = LogLevel.Warning, Message = "A passkey was asked for at the sign-in of {Account}, but it has none that may be used now (removed, turned off, or they can't be read).")]
    private static partial void LogNone(ILogger logger, string account);
}

/// <summary>
/// <see cref="PasskeyOperations.SignInVerify"/>: finishes a sign-in waiting for a code with a passkey instead. Wrong answers
/// count against the same limits as wrong codes: the account's sign-in budget and the challenge's own tries. The ticket's
/// <c>amr</c> is <c>pwd</c>, the key's kind (<c>swk</c> until verified attestation exists), <c>mfa</c> (C10 1.3).
/// </summary>
public sealed partial class PasskeySignInVerifyOperation(
    SignInChallenges challenges,
    Authenticators authenticators,
    AuthenticatorThrottle throttle,
    SignInSecondStep secondStep,
    Passkeys passkeys,
    IAccountDirectory directory,
    ITicketKey ticketKey,
    ILogger<PasskeySignInVerifyOperation> logger) : IBrokerOperation
{
    public string Name => PasskeyOperations.SignInVerify;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasskeySignInRequest>(request, out var input) || !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            input.ResponseJson is not { Length: > 0 and <= PasskeyRegistration.MaxResponseLength })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // As for codes: a ticket key that can't be read fails here, before the passkey's answer is used up.
        _ = ticketKey.Keys;

        if (challenges.Find(input.Challenge, input.PortalSessionId) is not { } pending)
        {
            LogRefused(logger, "(unknown)", "the sign-in waiting for a second step is unknown, expired or from another browser session");
            return PasskeySignIn.Expired(request);
        }

        if (!pending.Passkey)
        {
            return PasskeySignIn.NotOffered(request);
        }

        var account = await directory.FindBySidAsync(pending.Sid, cancellationToken);
        AuditScope.AddTarget(null, pending.Sid);
        if (account is not null)
        {
            AuditScope.SetActor(account);
        }

        if (account is null || !AccountPolicy.CanSignIn(account))
        {
            challenges.Complete(input.Challenge, pending);
            LogRefused(logger, pending.SamAccountName, "the account can no longer sign in");
            return PasskeySignIn.Expired(request);
        }

        var policy = authenticators.Policy;
        if (!policy.Enabled)
        {
            // Turned off while this sign-in waited: the password (or Entra) already counted, as it would for a code.
            challenges.Complete(input.Challenge, pending);
            return secondStep.Ticket(request, account, input.PortalSessionId, pending.Method, pending.SignedInAt, pending.ProvenMfa);
        }

        if (challenges.TakePasskeyStart(input.Challenge, pending) is not { } start)
        {
            LogRefused(logger, account.SamAccountName, "no passkey request was waiting (already used, or never asked for)");
            return PasskeySignIn.StartAgain(request);
        }

        if (!throttle.TryReserve(AuthenticatorUse.SignIn, account.Sid, policy, out var reservation))
        {
            LogRefused(logger, account.SamAccountName, "second steps are paused after too many wrong ones");
            return PasskeySignIn.NotAccepted(request);
        }

        if (await passkeys.ForSignInAsync(account, cancellationToken) is not { Usable.Count: > 0 } usable)
        {
            // Nothing was checked, so the try doesn't count.
            throttle.Release(AuthenticatorUse.SignIn, account.Sid, reservation);
            LogRefused(logger, account.SamAccountName, "it has no passkey that may be used now (removed, turned off, or they can't be read)");
            return PasskeySignIn.NotOffered(request);
        }

        PasskeyAssertionResult result;
        try
        {
            result = await PasskeyAssertion.CompleteAsync(
                usable.Site, start, input.ResponseJson, account.ObjectGuid!.Value, usable.Usable, passkeys.Now, cancellationToken);
        }
        catch (PasskeyException ex)
        {
            if (throttle.RecordFailure(AuthenticatorUse.SignIn, account.Sid, policy))
            {
                LogPaused(logger, account.SamAccountName, policy.MaxWrongCodes, (int)Math.Ceiling(policy.LockoutDuration.TotalMinutes));
            }

            var exhausted = challenges.RecordWrongAttempt(input.Challenge, pending);
            LogRefused(logger, account.SamAccountName, (ex.InnerException?.Message ?? ex.Message) + (exhausted ? "; that was the last try for this sign-in" : string.Empty));
            return exhausted ? PasskeySignIn.Expired(request) : PasskeySignIn.NotAccepted(request);
        }

        // Only one answer finishes a sign-in, even if two arrive together.
        if (!challenges.Complete(input.Challenge, pending))
        {
            throttle.Release(AuthenticatorUse.SignIn, account.Sid, reservation);
            return PasskeySignIn.Expired(request);
        }

        throttle.Reset(AuthenticatorUse.SignIn, account.Sid);
        if (!await passkeys.RecordUseAsync(account, result.Passkey, cancellationToken))
        {
            LogNotRecorded(logger, account.SamAccountName, result.Passkey.Name);
        }

        LogSignedIn(logger, account.SamAccountName, result.Passkey.Name, result.Passkey.Amr);
        return secondStep.Ticket(request, account, input.PortalSessionId, pending.Method, pending.SignedInAt, pending.ProvenMfa,
            justProven: pending.JustProven, passkeyKey: result.Passkey.Amr);
    }

    [LoggerMessage(EventId = 7806, Level = LogLevel.Information, Message = "Sign-in finished with the passkey \"{Name}\" for {Account} (amr {Key}).")]
    private static partial void LogSignedIn(ILogger logger, string account, string name, string key);

    [LoggerMessage(EventId = 7807, Level = LogLevel.Warning, Message = "Sign-in with a passkey refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 7809, Level = LogLevel.Warning, Message = "Second steps for {Account} (codes and passkeys) are refused for {Minutes} minutes after {Count} wrong ones.")]
    private static partial void LogPaused(ILogger logger, string account, int count, int minutes);

    [LoggerMessage(EventId = 7810, Level = LogLevel.Warning, Message = "{Account} signed in with the passkey \"{Name}\", but its counter and last use couldn't be saved.")]
    private static partial void LogNotRecorded(ILogger logger, string account, string name);
}

/// <summary>The answers the passkey sign-in operations share.</summary>
internal static class PasskeySignIn
{
    public static BrokerResponse Expired(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.ChallengeExpired, "That sign-in has expired. Sign in again.");

    public static BrokerResponse NotOffered(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, PasskeyErrorCodes.NotAccepted, "A passkey can't be used for this sign-in. Enter the code from your authenticator app.");

    public static BrokerResponse StartAgain(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, PasskeyErrorCodes.NotAccepted, "Try your passkey again.");

    public static BrokerResponse NotAccepted(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, PasskeyErrorCodes.NotAccepted,
            "That passkey didn't work. Try again, or enter the code from your authenticator app or one of your recovery codes.");
}
