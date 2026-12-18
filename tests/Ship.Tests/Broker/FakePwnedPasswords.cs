using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Ship.Broker.Core.PasswordQuality;

namespace Ship.Tests.Broker;

/// <summary>Have I Been Pwned's range API in memory: answers like the real one, padding included, and records what it was asked.</summary>
internal sealed class FakePwnedPasswords : IPwnedPasswordsRange
{
    private readonly Dictionary<string, long> _breached = new(StringComparer.Ordinal);

    public ConcurrentQueue<string> Prefixes { get; } = new();

    /// <summary>When set, every request fails like an unreachable service.</summary>
    public bool Unreachable { get; set; }

    /// <summary>When set, requests wait this long (on the real clock) before answering.</summary>
    public TimeSpan Delay { get; set; }

    public FakePwnedPasswords Add(string password, long count)
    {
        _breached[Sha1(password)] = count;
        return this;
    }

    public async Task<string> GetRangeAsync(string prefix, CancellationToken cancellationToken)
    {
        Prefixes.Enqueue(prefix);
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, cancellationToken);
        }

        if (Unreachable)
        {
            throw new HttpRequestException("No such host is known.");
        }

        var lines = _breached.Where(entry => entry.Key.StartsWith(prefix, StringComparison.Ordinal))
            .Select(entry => $"{entry.Key[5..]}:{entry.Value}")
            .Append("0000000000000000000000000000000000A:0");
        return string.Join("\r\n", lines);
    }

#pragma warning disable CA5350 // The format Have I Been Pwned uses.
    public static string Sha1(string password) => Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
#pragma warning restore CA5350
}
