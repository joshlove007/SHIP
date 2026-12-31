using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Entra;

/// <summary>
/// Whether Microsoft's ID tokens arrive without <c>auth_time</c>, which the app registration only sends as an optional claim.
/// Without it a Microsoft sign-in never counts as recent, so admins are told how to add it. Kept in memory: the next Microsoft
/// sign-in after the broker restarts records it again.
/// </summary>
public sealed class EntraSignInTimeStatus(IOptionsMonitor<EntraSignInPolicy> policy)
{
    private volatile bool _missing;

    /// <summary>True while Sign in with Microsoft is on and its latest token had no <c>auth_time</c>.</summary>
    public bool Missing => _missing && policy.CurrentValue.IsAvailable;

    /// <summary>Records what a verified token said; one with the claim clears the warning.</summary>
    public void Record(DateTimeOffset? authenticatedAt) => _missing = authenticatedAt is null;
}
