using System.Collections.Concurrent;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Accounts whose password was just set with an invite: their next sign-in sets up an authenticator app, whether or not the
/// policy requires one of them. Kept in memory for <see cref="Lifetime"/>; a broker restart forgets them.
/// </summary>
public sealed class InviteEnrollments(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(7);

    private readonly ConcurrentDictionary<string, DateTimeOffset> _until = new(StringComparer.OrdinalIgnoreCase);

    public void Add(string sid) => _until[sid] = timeProvider.GetUtcNow() + Lifetime;

    public bool Includes(string sid) => _until.TryGetValue(sid, out var until) && until > timeProvider.GetUtcNow();

    public void Remove(string sid) => _until.TryRemove(sid, out _);
}
