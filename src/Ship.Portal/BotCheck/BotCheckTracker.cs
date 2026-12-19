namespace Ship.Portal.BotCheck;

/// <summary>
/// What the bot check remembers to decide how hard to make it: challenges handed out per client address (and to everyone
/// in the last minute), and failed sign-ins per address and per username. Every table is bounded; one that is full of
/// live entries can't vouch for anyone, so until its entries expire it reports the most for anyone it doesn't know
/// (the highest difficulty, and sign-in asking for the check): never less work because SHIP forgot.
/// </summary>
internal sealed partial class BotCheckTracker(TimeProvider time, ILogger<BotCheckTracker> logger)
{
    public static readonly TimeSpan VolumeWindow = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan GlobalWindow = TimeSpan.FromMinutes(1);
    internal const int MaxTracked = 50_000;

    private readonly Counters _issued = new("challenges per address", VolumeWindow, time, logger);
    private readonly Counters _addressFailures = new("failed sign-ins per address", FailureWindow, time, logger);
    private readonly Counters _userFailures = new("failed sign-ins per username", FailureWindow, time, logger);
    private readonly Lock _globalGate = new();
    private (int Count, DateTimeOffset Start) _global;

    /// <summary>Counts a challenge for <paramref name="client"/>; returns how many it had in the window, this one included.</summary>
    public int ChallengeIssued(string? client) => _issued.Add(ClientKey(client));

    /// <summary>Counts a challenge for everyone; returns how many were handed out in the last minute, this one included.</summary>
    public int ChallengeIssuedGlobally()
    {
        var now = time.GetUtcNow();
        lock (_globalGate)
        {
            _global = _global.Start + GlobalWindow > now && _global.Count < int.MaxValue ? (_global.Count + 1, _global.Start) : (1, now);
            return _global.Count;
        }
    }

    public void SignInFailed(string? client, string? username)
    {
        _addressFailures.Add(ClientKey(client));
        if (UsernameKey(username) is { } user)
        {
            _userFailures.Add(user);
        }
    }

    /// <summary>A successful sign-in clears the username's count (not the address's, which one good account would otherwise reset).</summary>
    public void SignedIn(string? username)
    {
        if (UsernameKey(username) is { } user)
        {
            _userFailures.Remove(user);
        }
    }

    public int AddressFailures(string? client) => _addressFailures.Get(ClientKey(client));

    public int UsernameFailures(string? username) => UsernameKey(username) is { } user ? _userFailures.Get(user) : 0;

    /// <summary>Clients whose address isn't known share one key, so leaving it out never buys anything.</summary>
    internal static string ClientKey(string? client) => string.IsNullOrEmpty(client) ? "unknown" : client;

    /// <summary>
    /// The name part only, lowercased: <c>EXAMPLE\Jane.Doe</c>, <c>jane.doe@example.com</c> and <c>jane.doe</c> are one key,
    /// so writing the username another way never starts a fresh count (it can only make two people share one).
    /// </summary>
    internal static string? UsernameKey(string? username)
    {
        var name = (username ?? string.Empty).Trim();
        var slash = name.LastIndexOf('\\');
        if (slash >= 0)
        {
            name = name[(slash + 1)..];
        }

        var at = name.IndexOf('@', StringComparison.Ordinal);
        if (at >= 0)
        {
            name = name[..at];
        }

        name = name.Trim().ToLowerInvariant();
        return name.Length == 0 ? null : name.Length > 256 ? name[..256] : name;
    }

    private sealed partial class Counters(string name, TimeSpan window, TimeProvider time, ILogger logger)
    {
        private static readonly TimeSpan PruneInterval = TimeSpan.FromSeconds(5);
        private readonly Lock _gate = new();
        private readonly Dictionary<string, (int Count, DateTimeOffset Start)> _entries = new(StringComparer.Ordinal);
        private DateTimeOffset _saturatedUntil = DateTimeOffset.MinValue;
        private DateTimeOffset _nextPrune = DateTimeOffset.MinValue;

        public int Add(string key)
        {
            var now = time.GetUtcNow();
            lock (_gate)
            {
                if (_entries.TryGetValue(key, out var entry) && entry.Start + window > now)
                {
                    var count = entry.Count == int.MaxValue ? entry.Count : entry.Count + 1;
                    _entries[key] = (count, entry.Start);
                    return count;
                }

                if (_entries.Count >= MaxTracked && !Prune(now))
                {
                    if (_saturatedUntil <= now)
                    {
                        LogFull(logger, name);
                    }

                    _saturatedUntil = now + window;
                    return int.MaxValue;
                }

                _entries[key] = (1, now);
                return 1;
            }
        }

        public int Get(string key)
        {
            var now = time.GetUtcNow();
            lock (_gate)
            {
                return _entries.TryGetValue(key, out var entry) && entry.Start + window > now ? entry.Count
                    : _saturatedUntil > now ? int.MaxValue
                    : 0;
            }
        }

        public void Remove(string key)
        {
            lock (_gate)
            {
                _entries.Remove(key);
            }
        }

        // A full table is scanned at most every few seconds, so a flood of new keys can't make every request walk it.
        private bool Prune(DateTimeOffset now)
        {
            if (now < _nextPrune)
            {
                return false;
            }

            foreach (var stale in _entries.Where(entry => entry.Value.Start + window <= now).Select(entry => entry.Key).ToList())
            {
                _entries.Remove(stale);
            }

            _nextPrune = now + PruneInterval;
            return _entries.Count < MaxTracked;
        }

        [LoggerMessage(EventId = 1402, Level = LogLevel.Warning, Message = "The bot check can't track more {Table}, so it asks everyone it doesn't know for the most work until older entries expire.")]
        private static partial void LogFull(ILogger logger, string table);
    }
}
