using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// Limits how many confirmation codes go out per <see cref="Window"/>: per account, per address (whoever asks), and for
/// self-registration all together, so SHIP can't be used to flood a mailbox or the mail server. Notices to a previous
/// recovery email have budgets of their own (<see cref="NoticeKey"/>) with the same limits.
/// </summary>
/// <remarks>
/// Addresses are only kept as hashes. Every budget a send needs is checked and taken under one lock, so parallel requests
/// can't share what's left. If the table is full of live entries, sends are refused (fail closed).
/// </remarks>
public sealed class ContactCodeThrottle(TimeProvider timeProvider)
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    /// <summary>Codes one account may ask for per hour, whatever the address.</summary>
    public const int PerAccount = 5;

    /// <summary>Codes one address may receive per hour, whoever asks.</summary>
    public const int PerAddress = 3;

    /// <summary>The separate budget for notices to a previous recovery email, for an account or address key.</summary>
    public static string NoticeKey(string key) => "notice:" + key;

    /// <summary>The budget all self-registration codes share.</summary>
    public const string RegistrationKey = "registration";

    internal const int MaxTracked = 100_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _sent = new(StringComparer.Ordinal);

    public static string AccountKey(string sid)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        return "account:" + sid.ToUpperInvariant();
    }

    public static string AddressKey(string address)
    {
        ArgumentException.ThrowIfNullOrEmpty(address);
        return "address:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(address.Trim().ToLowerInvariant())));
    }

    /// <summary>Takes one send from every budget, or none of them (and returns false) when any is used up.</summary>
    public bool TryReserve(params (string Key, int Limit)[] budgets)
    {
        ArgumentNullException.ThrowIfNull(budgets);
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            var fresh = 0;
            foreach (var (key, limit) in budgets)
            {
                if (!_sent.TryGetValue(key, out var times))
                {
                    fresh++;
                    continue;
                }

                Expire(times, now);
                if (times.Count >= limit)
                {
                    return false;
                }
            }

            if (_sent.Count + fresh > MaxTracked && !PruneExpired(now, fresh))
            {
                return false;
            }

            foreach (var (key, _) in budgets)
            {
                if (!_sent.TryGetValue(key, out var times))
                {
                    _sent[key] = times = new Queue<DateTimeOffset>();
                }

                times.Enqueue(now);
            }

            return true;
        }
    }

    private static void Expire(Queue<DateTimeOffset> times, DateTimeOffset now)
    {
        while (times.TryPeek(out var oldest) && oldest + Window <= now)
        {
            times.Dequeue();
        }
    }

    /// <returns>True if room was made for <paramref name="needed"/> new entries.</returns>
    private bool PruneExpired(DateTimeOffset now, int needed)
    {
        foreach (var (key, times) in _sent.ToList())
        {
            Expire(times, now);
            if (times.Count == 0)
            {
                _sent.Remove(key);
            }
        }

        return _sent.Count + needed <= MaxTracked;
    }
}
