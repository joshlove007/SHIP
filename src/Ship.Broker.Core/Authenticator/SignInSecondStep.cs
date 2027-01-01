using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// The end of every sign-in (password or Entra), once the first proof checked out: either a session ticket, or a challenge
/// that asks for a code from the account's authenticator app, or has it set one up first when the policy requires one and
/// the set-up deadline has passed. Anything that can't be checked refuses the sign-in rather than skipping the code.
/// </summary>
public sealed partial class SignInSecondStep(
    Authenticators authenticators,
    WrittenPolicy written,
    AuthenticatorRequirement requirement,
    SignInChallenges challenges,
    SessionTicketService tickets,
    TimeProvider timeProvider,
    InviteEnrollments invited,
    Passkeys.Passkeys passkeys,
    ILogger<SignInSecondStep> logger)
{
    public const string UnavailableMessage =
        "Signing in needs your authenticator app, but SHIP can't check it right now. Try again in a moment, or ask your administrator to reset it.";

    /// <param name="method">How the first proof was given, for the ticket ("password", "entra").</param>
    /// <param name="signedInAt">When the person proved who they are (now for a password, auth_time for Entra).</param>
    /// <param name="provenMfa">The first proof already included a second factor (an Entra token whose amr says mfa).</param>
    /// <param name="enrolled">
    /// Accounts the portal saw with an authenticator app, checked against this (resolved) account's SID, whichever name was
    /// typed. When nothing is stored for this account but it's one of them, its
    /// authenticator was lost (the broker's data folder or key was rebuilt or discarded), so the sign-in is refused: letting
    /// it in with just the password, or set up a new app with only the password, would undo the second factor.
    /// </param>
    /// <returns>The response, and whether it's a finished sign-in (a ticket) rather than a challenge or a refusal.</returns>
    public async Task<(BrokerResponse Response, bool SignedIn)> FinishAsync(
        BrokerRequest request,
        DirectoryAccount account,
        string portalSessionId,
        string method,
        DateTimeOffset? signedInAt,
        bool provenMfa,
        RememberedEnrollments? enrolled,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(account);
        if (authenticators.PolicyOrNull is not { } policy)
        {
            // The Authenticator section can't be used. Password (and Entra) sign-in carries on only when what's written there
            // can't have asked for a code; otherwise nobody can be shown not to need one, so the sign-in is refused.
            if (written.RulesOutSignInCodes)
            {
                // Whether Entra's MFA is trusted can't be read either, so the ticket doesn't count it.
                return (Ticket(request, account, portalSessionId, method, signedInAt, provenMfa: false), true);
            }

            LogSectionUnusable(logger, account.SamAccountName);
            return (Unavailable(request), false);
        }

        // Entra's MFA counts as a second factor (here and in the ticket) only when the policy trusts it.
        var trustedMfa = provenMfa && policy.TrustEntraMfa;
        if (!policy.Enabled || policy.SignIn == AuthenticatorSignIn.Off || trustedMfa)
        {
            return (Ticket(request, account, portalSessionId, method, signedInAt, trustedMfa), true);
        }

        AuthenticatorRead stored;
        try
        {
            // In an attribute the user can write, anyone with the password could have swapped or cleared the second factor.
            if (await authenticators.UserCanChangeItAsync(account, "the sign-in was refused", cancellationToken))
            {
                return (Unavailable(request), false);
            }

            stored = await authenticators.ReadWithoutSecretAsync(account, cancellationToken);
        }
#pragma warning disable CA1031 // A store that can't be read refuses the sign-in; it never skips the code.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogReadFailed(logger, ex, account.SamAccountName);
            return (Unavailable(request), false);
        }

        if (stored.Unreadable)
        {
            LogRefused(logger, account.SamAccountName, "the stored authenticator can't be used");
            return (Unavailable(request), false);
        }

        if (stored.Record is null && enrolled?.Includes(account.Sid) == true)
        {
            LogLost(logger, account.SamAccountName, enrolled!.TooMany
                ? $"the portal remembers more than {RememberedEnrollments.MaxEntries} accounts with one, too many to send, so every account the broker has none for is refused"
                : "the portal saw one set up, but the broker has none (its data folder or key was lost), so the sign-in was refused");
            return (Unavailable(request), false);
        }

        if (stored.Record is not null)
        {
            invited.Remove(account.Sid);
        }
        else if (!invited.Includes(account.Sid))
        {
            if (!await requirement.IsRequiredAsync(account, cancellationToken))
            {
                return (Ticket(request, account, portalSessionId, method, signedInAt, trustedMfa), true);
            }

            if (policy.Deadline is { } deadline && timeProvider.GetUtcNow() < deadline)
            {
                LogGrace(logger, account.SamAccountName, policy.EnrollmentDeadline);
                return (Ticket(request, account, portalSessionId, method, signedInAt, trustedMfa), true);
            }
        }

        var setup = stored.Record is null;
        // A passkey stands in for the code only where there's a code to stand in for (so recovery codes exist too).
        var passkey = !setup && await passkeys.ForSignInAsync(account, cancellationToken) is { Usable.Count: > 0 };
        if (challenges.Issue(account, portalSessionId, method, signedInAt, setup, trustedMfa, passkey) is not { } challenge)
        {
            LogRefused(logger, account.SamAccountName, "too many sign-ins are waiting for a code");
            return (BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "Too many sign-ins are in progress. Try again in a moment."), false);
        }

        LogWaiting(logger, account.SamAccountName, setup ? "set up an authenticator app, which the policy requires" : "enter a code from their authenticator app");
        return (BrokerResponse.Ok(request.Id, new SignInResult(string.Empty, challenge.ExpiresAt, account.ToSummary(), new AuthenticatorChallenge(challenge.Token, challenge.ExpiresAt, setup, passkey))), false);
    }

    /// <summary>The finished sign-in's ticket, with any recovery codes of an authenticator just set up.</summary>
    /// <param name="provenMfa">The first proof included a second factor the policy trusts (Entra's MFA), proven at <paramref name="signedInAt"/>.</param>
    /// <param name="authenticatorConfirmed">A code from the account's authenticator (stored, or just set up) checked out, just now.</param>
    /// <param name="justProven">The first proof was made for this sign-in (<see cref="SignInChallenges.Pending.JustProven"/>), so the code finishes it.</param>
    /// <param name="passkeyKey">A passkey checked out, just now, instead of a code: what's known about its key (<c>swk</c> or <c>hwk</c>).</param>
    public BrokerResponse Ticket(
        BrokerRequest request,
        DirectoryAccount account,
        string portalSessionId,
        string method,
        DateTimeOffset? signedInAt,
        bool provenMfa,
        IReadOnlyList<string>? recoveryCodes = null,
        bool authenticatorConfirmed = false,
        bool justProven = false,
        string? passkeyKey = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(account);
        var secondFactor = authenticatorConfirmed ? new SecondFactorProof(OneTimeCode: true, timeProvider.GetUtcNow())
            : passkeyKey is not null ? new SecondFactorProof(OneTimeCode: false, timeProvider.GetUtcNow(), passkeyKey)
            : provenMfa ? new SecondFactorProof(OneTimeCode: false, signedInAt)
            : null;
        var (ticket, expiresAt, session) = tickets.Issue(
            account, portalSessionId, method, signedInAt, secondFactor, (authenticatorConfirmed || passkeyKey is not null) && justProven ? timeProvider.GetUtcNow() : null);
        return BrokerResponse.Ok(request.Id, new SignInResult(
            ticket, expiresAt, account.ToSummary(), RecoveryCodes: recoveryCodes, AuthenticatorConfirmed: authenticatorConfirmed,
            Amr: session.Amr, ObjectGuid: session.ObjectGuid, MfaAt: session.MfaAt));
    }

    public static BrokerResponse Unavailable(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Unavailable, UnavailableMessage);
    }

    [LoggerMessage(EventId = 1200, Level = LogLevel.Information, Message = "{Account} proved their password (or Microsoft sign-in) and must now {What}.")]
    private static partial void LogWaiting(ILogger logger, string account, string what);

    [LoggerMessage(EventId = 1202, Level = LogLevel.Warning, Message = "Sign-in with an authenticator code refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 1208, Level = LogLevel.Error, Message = "The authenticator stored for {Account} can't be used: {Reason}. An admin can reset it in the admin console.")]
    private static partial void LogLost(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 1210, Level = LogLevel.Information, Message = "{Account} signed in without an authenticator app, which the policy requires after {Deadline}.")]
    private static partial void LogGrace(ILogger logger, string account, string? deadline);

    [LoggerMessage(EventId = 1221, Level = LogLevel.Error, Message = "The sign-in of {Account} was refused: the Authenticator settings in policy.json can't be used (see event 3006 or 8007), and they may ask for a code at sign-in.")]
    private static partial void LogSectionUnusable(ILogger logger, string account);

    [LoggerMessage(EventId = 1218, Level = LogLevel.Error, Message = "Reading the authenticator of {Account} failed, so the sign-in was refused.")]
    private static partial void LogReadFailed(ILogger logger, Exception exception, string account);
}
