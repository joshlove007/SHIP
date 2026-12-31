using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Portal.Oidc;

/// <summary>
/// How often the token endpoint's client credentials grant may be tried, so it can't make the broker hash secrets without end,
/// and so nobody without an app's secret can stop that app getting tokens. Failed tries count against the address they came from
/// (<see cref="PerSource"/> a minute) and against all of them together (<see cref="InAll"/>), never against the app they name; an
/// app's own budget (<see cref="PerClient"/> tokens a minute) is only used by tries that succeed. A secret that has succeeded
/// since SHIP started isn't held back by other people's failures (they may share an address, behind a proxy), and an address
/// that hasn't failed this minute isn't held back by the total.
/// </summary>
internal sealed class OidcFeedTokenLimiter(TimeProvider time)
{
    public const int PerClient = 30;
    public const int PerSource = 30;
    public const int InAll = 300;
    private const int MaxTracked = 1000;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly Dictionary<string, (DateTimeOffset Start, int Count)> _failed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (DateTimeOffset Start, int Count)> _granted = new(StringComparer.Ordinal);

    // The hash of the secret that last succeeded for each app; only real apps get here.
    private readonly Dictionary<string, byte[]> _proven = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private (DateTimeOffset Start, int Count) _all;

    /// <summary>One try, counted as failed until <see cref="Succeeded"/> or <see cref="NotJudged"/> says otherwise.</summary>
    public sealed record Attempt(string ClientId, byte[] Secret, string Source, DateTimeOffset SourceStart, DateTimeOffset AllStart);

    /// <summary>Counts one try; null when it's over a limit.</summary>
    public Attempt? TryTake(IPAddress? address, string clientId, string secret)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(secret));
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (Current(_granted, clientId, now).Count >= PerClient)
            {
                return null;
            }

            if (_failed.Count >= MaxTracked)
            {
                foreach (var old in _failed.Where(pair => now - pair.Value.Start >= Window).Select(pair => pair.Key).ToList())
                {
                    _failed.Remove(old);
                }
            }

            if (now - _all.Start >= Window || now < _all.Start)
            {
                _all = (now, 0);
            }

            var source = Source(address);
            if (!_failed.ContainsKey(source) && _failed.Count >= MaxTracked)
            {
                source = "*";
            }

            var window = Current(_failed, source, now);
            var proven = _proven.TryGetValue(clientId, out var known) && CryptographicOperations.FixedTimeEquals(known, hash);
            if (!proven && (window.Count >= PerSource || (window.Count > 0 && _all.Count >= InAll)))
            {
                return null;
            }

            _failed[source] = (window.Start, window.Count + 1);
            _all = (_all.Start, _all.Count + 1);
            return new Attempt(clientId, hash, source, window.Start, _all.Start);
        }
    }

    /// <summary>The secret was right and a token was given: not a failure, and one of the app's own.</summary>
    public void Succeeded(Attempt attempt)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        var now = time.GetUtcNow();
        lock (_gate)
        {
            Uncount(attempt);
            var window = Current(_granted, attempt.ClientId, now);
            _granted[attempt.ClientId] = (window.Start, window.Count + 1);
            _proven[attempt.ClientId] = attempt.Secret;
        }
    }

    /// <summary>The secret was never judged (the broker couldn't answer), so the try doesn't count as a failure.</summary>
    public void NotJudged(Attempt attempt)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        lock (_gate)
        {
            Uncount(attempt);
        }
    }

    /// <summary>The broker refused the secret (perhaps one that was changed) or the app's feed, so it isn't a proven one any more.</summary>
    public void Refused(Attempt attempt)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        lock (_gate)
        {
            if (_proven.TryGetValue(attempt.ClientId, out var known) && CryptographicOperations.FixedTimeEquals(known, attempt.Secret))
            {
                _proven.Remove(attempt.ClientId);
            }
        }
    }

    private void Uncount(Attempt attempt)
    {
        if (_failed.TryGetValue(attempt.Source, out var window) && window.Start == attempt.SourceStart)
        {
            if (window.Count <= 1)
            {
                _failed.Remove(attempt.Source);
            }
            else
            {
                _failed[attempt.Source] = (window.Start, window.Count - 1);
            }
        }

        if (_all.Start == attempt.AllStart && _all.Count > 0)
        {
            _all = (_all.Start, _all.Count - 1);
        }
    }

    private static (DateTimeOffset Start, int Count) Current(Dictionary<string, (DateTimeOffset Start, int Count)> windows, string key, DateTimeOffset now) =>
        windows.TryGetValue(key, out var window) && now - window.Start < Window && now >= window.Start ? window : (now, 0);

    // An IPv6 caller usually has a whole /64 to choose addresses from, so that's what counts as one.
    private static string Source(IPAddress? address)
    {
        if (address is null)
        {
            return "unknown";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6 ? Convert.ToHexString(address.GetAddressBytes(), 0, 8) : address.ToString();
    }
}

/// <summary>
/// How often one app may read the directory feed: 120 a minute (a snapshot of a household is a few pages, and changes are polled every
/// 15 to 30 seconds) and 1,200 in all. Only a caller holding a feed token gets this far, so every read counts against its app.
/// </summary>
internal sealed class DirectoryFeedReadLimiter(TimeProvider time)
{
    public const int PerClientReads = 120;
    public const int InAllReads = 1_200;
    private const int MaxTracked = 500;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly Dictionary<string, (DateTimeOffset Start, int Count)> _windows = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private (DateTimeOffset Start, int Count) _all;

    /// <summary>Counts one read; false when it's over the limit.</summary>
    public bool TryTake(string clientId)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (now - _all.Start >= Window || now < _all.Start)
            {
                _all = (now, 0);
            }

            if (_all.Count >= InAllReads)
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

            if (window.Count >= PerClientReads)
            {
                return false;
            }

            _windows[key] = (window.Start, window.Count + 1);
            _all = (_all.Start, _all.Count + 1);
            return true;
        }
    }
}
