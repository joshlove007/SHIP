using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Passwords;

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
        if (account is not null)
        {
            // The account the attempt is for, so its page lists failed attempts too; who acts is only known once the password was right.
            AuditScope.AddTarget(null, account.Sid);
        }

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
        AuditScope.SetActor(account);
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
