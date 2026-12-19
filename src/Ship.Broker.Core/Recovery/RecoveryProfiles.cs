using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// Finds the recovery profile for an account: looks up the groups the profiles name (briefly cached, as the broker), then
/// applies <see cref="RecoveryEligibility.Match"/>.
/// </summary>
public sealed partial class RecoveryProfiles(
    IRecoveryDirectory directory, IOptionsMonitor<RecoveryPolicy> policy, TimeProvider timeProvider, ILogger<RecoveryProfiles> logger)
{
    public static readonly TimeSpan GroupCacheTime = TimeSpan.FromMinutes(5);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, (string? Sid, DateTimeOffset Fetched)> _groups = new(StringComparer.OrdinalIgnoreCase);

    public RecoveryPolicy Policy => policy.CurrentValue;

    public async Task<RecoveryMatch> MatchAsync(RecoveryAccount? candidate, CancellationToken cancellationToken)
    {
        var current = Policy;
        // Only look groups up for accounts that could use recovery at all: unknown usernames are answered after the same time
        // floor anyway, and a failed lookup shouldn't leave a disabled or out-of-scope account undecided.
        if (candidate is null || !AccountPolicy.CanSignIn(candidate.Account) ||
            !RecoveryEligibility.IsInAllowedOus(candidate.Account.DistinguishedName, current.AllowedOus))
        {
            return RecoveryEligibility.Match(candidate, current, new Dictionary<string, string?>());
        }

        Dictionary<string, string?> groupSids;
        try
        {
            groupSids = await ResolveGroupsAsync(current, cancellationToken);
        }
#pragma warning disable CA1031 // Any directory failure gets the same refusal as everything else.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            // Refused rather than matched without the group: falling through to another profile could mean weaker methods.
            LogGroupLookupFailed(logger, ex, candidate.Account.SamAccountName);
            return RecoveryMatch.Unknown("looking up a recovery profile's groups failed");
        }

        return RecoveryEligibility.Match(candidate, current, groupSids);
    }

    private async Task<Dictionary<string, string?>> ResolveGroupsAsync(RecoveryPolicy current, CancellationToken cancellationToken)
    {
        var resolved = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var now = timeProvider.GetUtcNow();
        foreach (var profile in current.Profiles.Where(profile => profile is not null))
        {
            foreach (var group in profile.Groups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()))
            {
                if (resolved.ContainsKey(group))
                {
                    continue;
                }

                (string? Sid, DateTimeOffset Fetched) cached;
                lock (_gate)
                {
                    _groups.TryGetValue(group, out cached);
                }

                if (cached.Fetched == default || now - cached.Fetched >= GroupCacheTime)
                {
                    cached = (await directory.FindGroupSidAsync(group, cancellationToken), now);
                    if (cached.Sid is null)
                    {
                        LogGroupMissing(logger, group, profile.Name);
                    }

                    lock (_gate)
                    {
                        _groups[group] = cached;
                    }
                }

                resolved[group] = cached.Sid;
            }
        }

        return resolved;
    }

    [LoggerMessage(EventId = 6115, Level = LogLevel.Error, Message = "Looking up the recovery profiles' groups for {Account} failed, so recovery was refused like any other.")]
    private static partial void LogGroupLookupFailed(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 6107, Level = LogLevel.Warning, Message = "The group '{Group}' in the recovery profile '{Profile}' wasn't found, so recovery is refused for accounts that profile, or one listed before it, would decide on until it's fixed.")]
    private static partial void LogGroupMissing(ILogger logger, string group, string profile);
}
