using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// What the questions setup and recovery share: reading a user's stored answers, choosing which questions recovery asks
/// (and decoys for everyone else), checking answers and hashing new ones.
/// </summary>
public sealed partial class SecurityQuestions(
    ResponseStores stores,
    IAnswerPepper pepper,
    IOptionsMonitor<SecurityQuestionsPolicy> policy,
    BrokerOperationOptions options,
    ILogger<SecurityQuestions> logger)
{
    // Hashing for decoy work only needs to cost the same, not to be secret, so it never depends on the real pepper.
    private static readonly IAnswerPepper DecoyPepper = new EphemeralAnswerPepper();

    // Only for decoys, after the admin's questions and SHIP's defaults: together there are always more than the most
    // questions recovery can ask (QuestionsToAsk is at most 10), so a decoy set is never shorter than a real one.
    private static readonly string[] ExtraDecoys =
    [
        "What was the name of your first teacher?",
        "What was your childhood nickname?",
        "In what town did your parents meet?",
        "What was the name of the street you lived on in third grade?",
    ];

    private readonly Lock _gate = new();
    private byte[]? _selectionKey;

    public SecurityQuestionsPolicy Policy => policy.CurrentValue;

    public IResponseStore Store => stores.Current;

    /// <summary>The user's stored answers and the raw value they came from, or nulls when there are none (or SHIP can't read them).</summary>
    public async Task<(StoredResponseSet? Set, string? Raw)> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var raw = await Store.ReadAsync(account, cancellationToken);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return (null, null);
        }

        var set = StoredResponseSet.Parse(raw);
        if (set is null)
        {
            LogUnreadable(logger, account.SamAccountName);
        }

        return (set, raw);
    }

    /// <summary>
    /// The questions recovery asks this user: <see cref="SecurityQuestionsPolicy.QuestionsToAsk"/> of their answers, picked
    /// at random but the same every time until the answers change, so asking again can't be used to wait for easier ones.
    /// Null when the user has fewer answers SHIP can check than that.
    /// </summary>
    public IReadOnlyList<StoredResponse>? Select(DirectoryAccount account, StoredResponseSet set, string raw)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(set);
        ArgumentNullException.ThrowIfNull(raw);
        var usable = set.Usable;
        var count = Policy.EffectiveQuestionsToAsk;
        if (usable.Count < count)
        {
            return null;
        }

        var seed = $"real\n{account.Sid.ToUpperInvariant()}\n{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)))}";
        return [.. Shuffle(usable, seed).Take(count)];
    }

    /// <summary>
    /// Questions for a username that can't use security questions right now (unknown, not eligible, no answers), picked
    /// from the admin's list the same way every time, so they look like a real account's. They're seeded with the name the
    /// way the directory resolves it (<see cref="DirectoryText.LoginName.LookupKey"/>): spellings the directory treats as
    /// the same name (jdoe, jdoe@&lt;AD domain or UPN suffix&gt;) get the same decoys, and spellings it treats as different
    /// names (jdoe@other.example) get different ones, as they would for a real account.
    /// </summary>
    /// <param name="knownSuffixes">The suffixes the directory drops when looking names up (<see cref="Recovery.IRecoveryDirectory.GetUpnSuffixesAsync"/>).</param>
    public IReadOnlyList<string> Decoys(string login, IEnumerable<string> knownSuffixes)
    {
        ArgumentNullException.ThrowIfNull(login);
        var seed = "decoy\n" + DirectoryText.LoginName.LookupKey(login, knownSuffixes).ToUpperInvariant();
        // Always exactly as many as a real account is asked. When users may write their own questions the admin's list can
        // be shorter than that, so it's topped up from SHIP's defaults and a few more.
        var count = Policy.EffectiveQuestionsToAsk;
        var pool = Policy.Pool.Count >= count
            ? Policy.Pool
            : [.. Policy.Pool.Concat(new SecurityQuestionsPolicy().Pool).Concat(ExtraDecoys).Distinct(StringComparer.OrdinalIgnoreCase)];
        try
        {
            return [.. Shuffle(pool, seed).Take(count)];
        }
#pragma warning disable CA1031 // Without the pepper every account gets these, real or not, so it stays uniform.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogPepperUnavailable(logger, ex);
            return [.. pool.Take(count)];
        }
    }

    /// <summary>
    /// How many of the <paramref name="asked"/> questions were answered right. Every answer is checked, even after a wrong
    /// one, so the time taken doesn't say which was wrong. <paramref name="answers"/> are keyed by
    /// <see cref="SecurityQuestionsPolicy.QuestionText"/>.
    /// </summary>
    public int CountCorrect(IReadOnlyList<StoredResponse> asked, IReadOnlyDictionary<string, string> answers)
    {
        ArgumentNullException.ThrowIfNull(asked);
        ArgumentNullException.ThrowIfNull(answers);
        var correct = 0;
        foreach (var response in asked)
        {
            var typed = answers.TryGetValue(SecurityQuestionsPolicy.QuestionText(response.Question), out var answer) ? answer : string.Empty;
            if (response.Answer.Matches(typed, pepper))
            {
                correct++;
            }
        }

        return correct;
    }

    /// <summary>Hashes the answers like a real check would, for requests that are refused anyway, so they take as long.</summary>
    public void SpendDecoyWork(int answers)
    {
        var salt = new byte[ShipResponseSet.SaltBytes];
        for (var i = 0; i < Math.Clamp(answers, 1, 10); i++)
        {
            _ = ShipResponseSet.Hash("decoy", salt, options.AnswerHashIterations, DecoyPepper);
        }
    }

    /// <summary>The value to store for these answers, in SHIP's format. The answers must already have passed the policy.</summary>
    public string Hash(IReadOnlyList<(string Question, bool AdminDefined, string Answer)> answers, DateTimeOffset now) =>
        ShipResponseSet.Create(answers, Policy.CaseInsensitive, now, pepper, options.AnswerHashIterations);

    // A Fisher-Yates shuffle driven by HMAC(selection key, seed), so it's stable for a seed and unpredictable without the pepper.
    private T[] Shuffle<T>(IReadOnlyList<T> items, string seed)
    {
        var order = items.ToArray();
        var key = HMACSHA256.HashData(SelectionKey(), Encoding.UTF8.GetBytes(seed));
        Span<byte> counter = stackalloc byte[4];
        for (var i = order.Length - 1; i > 0; i--)
        {
            BinaryPrimitives.WriteInt32BigEndian(counter, i);
            var draw = BinaryPrimitives.ReadUInt64BigEndian(HMACSHA256.HashData(key, counter));
            var j = (int)(draw % (ulong)(i + 1));
            (order[i], order[j]) = (order[j], order[i]);
        }

        return order;
    }

    // Kept only once it worked: a pepper that couldn't be read this time (a transient DPAPI or file error) is tried again.
    private byte[] SelectionKey()
    {
        lock (_gate)
        {
            return _selectionKey ??= HMACSHA256.HashData(pepper.Value.Span, "SHIP question selection v1"u8);
        }
    }

    [LoggerMessage(EventId = 6117, Level = LogLevel.Error, Message = "The answer key couldn't be read, so recovery showed questions picked without it, for every account alike.")]
    private static partial void LogPepperUnavailable(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6108, Level = LogLevel.Error, Message = "The stored security answers of {Account} couldn't be read: the value is damaged or in a format SHIP doesn't know.")]
    private static partial void LogUnreadable(ILogger logger, string account);
}
