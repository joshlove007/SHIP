using Ship.Channel;

namespace Ship.Broker.Core.Operations;

public sealed class BrokerOperationOptions
{
    /// <summary>
    /// Every failed credential check takes at least this long, so an unknown username (no password check needed) can't
    /// be told apart from a wrong password by timing. Windows itself delays a failed logon by about 2 to 3 seconds
    /// (measured on a Server 2025 DC), so the floor has to sit above that.
    /// </summary>
    public TimeSpan MinimumFailureDuration { get; set; } = TimeSpan.FromSeconds(3.5);
}

/// <summary>
/// The shared front door for anything that takes a username and a password (sign-in, password change): looks the account
/// up, applies the per-account throttle and the account policy, and makes every failure look and take the same.
/// </summary>
public sealed class CredentialGate(IAccountDirectory directory, SignInThrottle throttle, BrokerOperationOptions options, TimeProvider timeProvider)
{
    public const string InvalidCredentialsMessage = "The username or password is incorrect, or this account can't sign in here.";

    /// <summary>
    /// Finds the account for <paramref name="login"/> and takes one attempt from its budget. When it returns no account,
    /// <see cref="Entry.RefusalReason"/> says why (for the event log) and the caller should answer with
    /// <see cref="FailAsync"/>.
    /// </summary>
    public async Task<Entry> EnterAsync(string login, CancellationToken cancellationToken)
    {
        var started = timeProvider.GetTimestamp();
        var account = await directory.FindByLoginAsync(login, cancellationToken);
        // Only real accounts can be guessed at, so only they get a counter; unknown names can't fill the table.
        if (account is not null && !throttle.TryReserveAttempt(account.Sid))
        {
            return new Entry(started, null, "throttled after repeated attempts");
        }

        if (account is null || !AccountPolicy.CanSignIn(account))
        {
            return new Entry(started, null, account is null ? "no such user" : "account may not use SHIP");
        }

        return new Entry(started, account, null);
    }

    /// <summary>The credentials were right (even if something else then failed): clear the account's attempt count.</summary>
    public void Succeeded(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        throttle.Reset(account.Sid);
    }

    /// <summary>The one generic answer for a wrong password, unknown, throttled or disallowed account, after the timing floor.</summary>
    public async Task<BrokerResponse> FailAsync(BrokerRequest request, Entry entry, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var remaining = options.MinimumFailureDuration - timeProvider.GetElapsedTime(entry.Started);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }

        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidCredentials, InvalidCredentialsMessage);
    }

    public sealed record Entry(long Started, DirectoryAccount? Account, string? RefusalReason);
}

/// <summary>Turns a session ticket from the portal into the signed-in account, or null.</summary>
public sealed class SessionResolver(SessionTicketService tickets, IAccountDirectory directory)
{
    public const string InvalidSessionMessage = "Your session has ended. Sign in again.";

    /// <summary>The account behind a valid ticket, looked up again so a since-disabled account loses access at once.</summary>
    public async Task<DirectoryAccount?> ResolveAsync(SessionRequest? session, CancellationToken cancellationToken) =>
        (await ResolveSessionAsync(session, cancellationToken))?.Account;

    /// <summary>Like <see cref="ResolveAsync"/>, plus the ticket itself (for example to see how long ago the user signed in).</summary>
    public async Task<ResolvedSession?> ResolveSessionAsync(SessionRequest? session, CancellationToken cancellationToken)
    {
        if (session is null || tickets.Validate(session.Ticket, session.PortalSessionId) is not { } ticket)
        {
            return null;
        }

        var account = await directory.FindBySidAsync(ticket.Sid, cancellationToken);
        return account is not null && AccountPolicy.CanSignIn(account) ? new ResolvedSession(account, ticket) : null;
    }

    public static BrokerResponse InvalidSession(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidSession, InvalidSessionMessage);
    }
}

/// <summary>A signed-in account and the ticket that proved it.</summary>
public sealed record ResolvedSession(DirectoryAccount Account, SessionTicket Ticket);