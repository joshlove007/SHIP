using System.Threading.RateLimiting;

namespace Ship.Portal.Auth;

/// <summary>
/// One budget per client address for everything that tries a password: the sign-in form and password changes (which
/// run inside a Blazor circuit, where ASP.NET's endpoint rate limiting doesn't apply). The broker also throttles per
/// account; this stops one client from spraying passwords across many accounts.
/// </summary>
internal sealed class PasswordAttemptLimiter : IDisposable
{
    public const int PermitsPerMinute = 10;

    private readonly PartitionedRateLimiter<string> _limiter = PartitionedRateLimiter.Create<string, string>(client =>
        RateLimitPartition.GetFixedWindowLimiter(client, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = PermitsPerMinute,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        }));

    /// <summary>Takes one attempt for <paramref name="client"/>; false when it has used up its budget for now.</summary>
    public bool TryAcquire(string? client)
    {
        using var lease = _limiter.AttemptAcquire(string.IsNullOrEmpty(client) ? "unknown" : client);
        return lease.IsAcquired;
    }

    public void Dispose() => _limiter.Dispose();
}
