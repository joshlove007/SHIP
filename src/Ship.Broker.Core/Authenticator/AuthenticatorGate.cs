using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// The front door of the My profile operations: a valid session, authenticator apps turned on, and (for changes) a recent
/// sign-in, so a session left open on a shared computer can't be used to add someone else's phone.
/// </summary>
public sealed partial class AuthenticatorGate(
    SessionResolver sessions, Authenticators authenticators, AuthenticatorRequirement requirement, TimeProvider timeProvider, ILogger<AuthenticatorGate> logger)
{
    /// <param name="change">What is being done, for the event log.</param>
    public async Task<(ResolvedSession? Session, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, string change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (await sessions.ResolveSessionAsync(session, cancellationToken) is not { } resolved)
        {
            return (null, SessionResolver.InvalidSession(request));
        }

        var name = resolved.Account.SamAccountName;
        if (!authenticators.Policy.Enabled)
        {
            LogRefused(logger, change, name, "authenticator apps are turned off in the broker policy");
            return (null, BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Disabled, "Authenticator apps aren't turned on here."));
        }

        if (!resolved.Ticket.IsRecentSignIn(ConfirmGroup.AccountSecurity, authenticators.Policy.SaveMaxSignInAge, timeProvider.GetUtcNow()))
        {
            LogRefused(logger, change, name, "the sign-in is older than the policy allows for this");
            return (null, BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.ReauthenticationRequired, "For your security, sign in again before changing your authenticator app."));
        }

        return (resolved, null);
    }

    /// <summary>Until when the session may make changes; null when it never may (an Entra sign-in without auth_time).</summary>
    public DateTimeOffset? RecentSignInUntil(SessionTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return ticket.RecentSignInUntil(ConfirmGroup.AccountSecurity, authenticators.Policy.SaveMaxSignInAge);
    }

    public async Task<AuthenticatorStatus> StatusAsync(ResolvedSession session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        var policy = authenticators.Policy;
        if (!policy.Enabled)
        {
            return new AuthenticatorStatus(false, false, null, 0, false, null, false, false, null) { ConfirmHere = session.Ticket.Method != EntraSignIn.Method };
        }

        var stored = await authenticators.ReadWithoutSecretAsync(session.Account, cancellationToken);
        var required = await requirement.IsRequiredAsync(session.Account, cancellationToken);
        var now = timeProvider.GetUtcNow();
        var until = RecentSignInUntil(session.Ticket);
        return new AuthenticatorStatus(
            true,
            stored.IsSet,
            stored.Record?.CreatedAt,
            stored.Record?.RecoveryCodesLeft ?? 0,
            required,
            required && policy.Deadline is { } deadline && deadline > now ? deadline : null,
            policy.SignIn != AuthenticatorSignIn.Off,
            stored.Unreadable,
            until > now ? until : null)
        {
            ConfirmHere = session.Ticket.Method != EntraSignIn.Method,
        };
    }

    public void Refused(string change, DirectoryAccount account, string reason)
    {
        ArgumentNullException.ThrowIfNull(account);
        LogRefused(logger, change, account.SamAccountName, reason);
    }

    [LoggerMessage(EventId = 1206, Level = LogLevel.Warning, Message = "Authenticator change ({Change}) refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string change, string account, string reason);
}
