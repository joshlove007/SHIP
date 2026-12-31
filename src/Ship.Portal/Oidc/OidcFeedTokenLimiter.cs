namespace Ship.Portal.Oidc;

/// <summary>
/// How often the token endpoint's client credentials grant may be tried: at most <see cref="PerClient"/> a minute for one app and
/// <see cref="InAll"/> in all, so it can't make the broker hash secrets without end. Names of apps that aren't known are counted
/// together once the table is full, so a flood of made-up client IDs can't grow it.
/// </summary>
internal class OidcFeedTokenLimiter(TimeProvider time, int perClient = OidcFeedTokenLimiter.PerClient, int inAll = OidcFeedTokenLimiter.InAll)
{
    public const int PerClient = 30;
    public const int InAll = 300;
    private const int MaxTracked = 500;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly Dictionary<string, (DateTimeOffset Start, int Count)> _windows = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private (DateTimeOffset Start, int Count) _all;

    /// <summary>Counts one try; false when it's over the limit.</summary>
    public bool TryTake(string clientId)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (now - _all.Start >= Window || now < _all.Start)
            {
                _all = (now, 0);
            }

            if (_all.Count >= inAll)
            {
                return false;
            }

            if (_windows.Count >= MaxTracked)
            {
                foreach (var old in _windows.Where(pair => now - pair.Value.Start >= Window).Select(pair => pair.Key).ToList())
                {
                    _windows.Remove(old);
                }
            }

            var key = _windows.ContainsKey(clientId) || _windows.Count < MaxTracked ? clientId : "*";
            if (!_windows.TryGetValue(key, out var window) || now - window.Start >= Window || now < window.Start)
            {
                window = (now, 0);
            }

            if (window.Count >= perClient)
            {
                return false;
            }

            _windows[key] = (window.Start, window.Count + 1);
            _all = (_all.Start, _all.Count + 1);
            return true;
        }
    }
}

/// <summary>
/// How often one app may read the directory feed: 120 a minute (a snapshot of a household is a few pages, and changes are polled every
/// 15 to 30 seconds) and 1,200 in all.
/// </summary>
internal sealed class DirectoryFeedReadLimiter(TimeProvider time) : OidcFeedTokenLimiter(time, PerClientReads, InAllReads)
{
    public const int PerClientReads = 120;
    public const int InAllReads = 1_200;
}
