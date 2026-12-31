using System.Threading.RateLimiting;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.BotCheck;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Broker;

/// <summary>
/// The forgotten-password calls. On top of the broker's own per-account limits, each client (by IP address, as seen
/// through the trusted reverse proxy) gets <see cref="PermitLimit"/> recovery calls per <see cref="Window"/>, so one
/// visitor can't spray codes or usernames at the broker. Setting a new password also takes an attempt from the shared
/// <see cref="PasswordAttemptLimiter"/>, like every other flow that sends a password, and starting one (which mails a code)
/// needs a solved bot check (<see cref="BotCheckService"/>).
/// </summary>
internal sealed class RecoveryClient(BrokerClient broker, PasswordAttemptLimiter passwordAttempts, BotCheckService botChecks, SessionRevocations revocations) : IDisposable
{
    public const int PermitLimit = 10;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);
    public const string ThrottledMessage = "Too many attempts from your network. Wait a few minutes and try again.";

    private readonly PartitionedRateLimiter<string> _limiter = PartitionedRateLimiter.Create<string, string>(client =>
        RateLimitPartition.GetFixedWindowLimiter(client, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = PermitLimit,
            Window = Window,
            QueueLimit = 0,
        }));

    /// <summary>
    /// Starts (or restarts, for a new code) a recovery; needs a solved bot check, refused like any other failure without one.
    /// With <paramref name="via"/> <see cref="RecoveryCodeVia.Push"/> the code goes to the push channel instead of email.
    /// </summary>
    public Task<BrokerResult<RecoveryStartResult>> StartAsync(
        string? client, string username, string portalSessionId, BotCheckProof? proof, CancellationToken cancellationToken, string? via = null) =>
        CallAsync<RecoveryStartResult>(client, RecoveryOperations.Start, new RecoveryStartRequest(username, portalSessionId, via), cancellationToken,
            () => botChecks.PassesAsync(BotCheckPurpose.Recovery, client, proof, cancellationToken));

    public Task<BrokerResult<RecoveryVerifyResult>> VerifyAsync(
        string? client, string username, string code, string portalSessionId, CancellationToken cancellationToken, string? via = null) =>
        CallAsync<RecoveryVerifyResult>(client, RecoveryOperations.Verify, new RecoveryVerifyRequest(username, code, portalSessionId, via), cancellationToken);

    public Task<BrokerResult<RecoveryQuestionsResult>> QuestionsAsync(string? client, string username, string portalSessionId, CancellationToken cancellationToken) =>
        CallAsync<RecoveryQuestionsResult>(client, RecoveryOperations.Questions, new RecoveryQuestionsRequest(username, portalSessionId), cancellationToken);

    public Task<BrokerResult<RecoveryVerifyResult>> AnswerAsync(
        string? client, string username, IReadOnlyList<RecoveryAnswer> answers, string portalSessionId, CancellationToken cancellationToken) =>
        CallAsync<RecoveryVerifyResult>(client, RecoveryOperations.Answer, new RecoveryAnswerRequest(username, portalSessionId, answers), cancellationToken);

    public Task<BrokerResult<RecoveryVerifyResult>> AuthenticatorAsync(string? client, string username, string code, string portalSessionId, CancellationToken cancellationToken) =>
        CallAsync<RecoveryVerifyResult>(client, RecoveryOperations.Authenticator, new RecoveryAuthenticatorRequest(username, portalSessionId, code), cancellationToken);

    /// <summary>
    /// Sets the new password; once it's set, whoever else was signed in to the account is signed out. So are they when the
    /// broker's answer is lost (it may have set the password), by <paramref name="verifiedAccount"/>: the username the broker
    /// named when the code or answers were checked.
    /// </summary>
    public async Task<BrokerResult<RecoveryResetResult>> ResetAsync(
        string? client, string resetToken, string portalSessionId, string newPassword, CancellationToken cancellationToken, string? verifiedAccount = null)
    {
        if (!passwordAttempts.TryAcquire(client))
        {
            return new BrokerResult<RecoveryResetResult>(null, BrokerErrorCodes.Throttled, ThrottledMessage);
        }

        var result = await CallAsync<RecoveryResetResult>(client, RecoveryOperations.Reset, new RecoveryResetRequest(resetToken, portalSessionId, newPassword), cancellationToken);
        if (result.Value is { } reset)
        {
            revocations.PasswordRecovered(reset.Sid, reset.SamAccountName);
        }
        else if (result.ErrorCode is BrokerErrorCodes.Unavailable or BrokerErrorCodes.BrokerError && !string.IsNullOrEmpty(verifiedAccount))
        {
            revocations.PasswordMaybeRecovered(verifiedAccount);
        }

        return result;
    }

    /// <summary>Clears a lockout with the token a finished recovery earned, leaving the password as it is.</summary>
    public Task<BrokerResult<RecoveryUnlockResult>> UnlockAsync(string? client, string resetToken, string portalSessionId, CancellationToken cancellationToken) =>
        CallAsync<RecoveryUnlockResult>(client, RecoveryOperations.Unlock, new RecoveryUnlockRequest(resetToken, portalSessionId), cancellationToken);

    /// <summary>
    /// "Forgot your username?" (it may mail the address). Shares the recovery calls' budget per client, so it can't be used to
    /// get more tries, and needs a solved bot check like starting a recovery.
    /// </summary>
    public Task<BrokerResult<RecoveryUsernameResult>> UsernameAsync(string? client, string email, BotCheckProof? proof, CancellationToken cancellationToken) =>
        CallAsync<RecoveryUsernameResult>(client, RecoveryOperations.Username, new RecoveryUsernameRequest(email), cancellationToken,
            () => botChecks.PassesAsync(BotCheckPurpose.Recovery, client, proof, cancellationToken));

    public void Dispose() => _limiter.Dispose();

    /// <param name="botCheck">Checked after the per-client limit and before the broker; false refuses with the forms' generic answer.</param>
    private async Task<BrokerResult<T>> CallAsync<T>(string? client, string operation, object payload, CancellationToken cancellationToken, Func<Task<bool>>? botCheck = null)
        where T : class
    {
        // Clients whose address isn't known share one budget, so leaving it out never buys more attempts.
        using var lease = _limiter.AttemptAcquire(string.IsNullOrEmpty(client) ? "unknown" : client);
        if (!lease.IsAcquired)
        {
            return new BrokerResult<T>(null, BrokerErrorCodes.Throttled, ThrottledMessage);
        }

        if (botCheck is not null && !await botCheck())
        {
            return new BrokerResult<T>(null, BrokerErrorCodes.Denied, ShipText.SomethingWentWrong);
        }

        // The address also goes into the notice the account's owner gets after a reset (never to whoever asked).
        return await broker.CallAsync<T>(operation, payload, cancellationToken, clientAddress: client);
    }
}
