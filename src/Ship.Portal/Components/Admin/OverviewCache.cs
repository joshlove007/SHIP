using System.Collections.Concurrent;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// Remembers the Overview's answers for a few minutes per admin (by SID), so opening the console again doesn't read, and
/// log, everything again. Only successful answers are kept, and only for the admin who asked.
/// </summary>
internal sealed class OverviewCache(TimeProvider time)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>For what changes while you watch: lockouts, and who is paused.</summary>
    public static readonly TimeSpan ShortLifetime = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<(string Admin, string Tile), (DateTimeOffset At, OverviewValue Value)> _values = new();

    public async Task<OverviewValue> GetAsync(string? admin, string tile, bool fresh, TimeSpan lifetime, Func<Task<OverviewValue>> read)
    {
        var now = time.GetUtcNow();
        if (admin is not null && !fresh && _values.TryGetValue((admin, tile), out var kept) && now - kept.At < lifetime)
        {
            return kept.Value with { AsOf = kept.At };
        }

        var value = await read();
        if (admin is not null && value.Error is null)
        {
            foreach (var old in _values.Where(entry => now - entry.Value.At >= Lifetime).ToList())
            {
                _values.TryRemove(old.Key, out _);
            }

            _values[(admin, tile)] = (now, value);
        }

        return value;
    }
}
