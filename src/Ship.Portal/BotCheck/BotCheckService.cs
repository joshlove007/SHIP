using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Ship.Channel;

namespace Ship.Portal.BotCheck;

/// <summary>
/// SHIP's own bot check (proof of work) for the anonymous forms. The portal hands the browser a challenge (16 random bytes,
/// a difficulty and an expiry) signed with <see cref="BotCheckKey"/> and bound to the form and the client's address; the
/// browser finds a counter so SHA-256(nonce || counter as 8 bytes, big-endian) starts with that many zero bits; the form
/// sends both back and the portal checks them once. Nothing is stored per challenge until a solution is accepted, so
/// handing out challenges costs an HMAC.
/// </summary>
/// <remarks>
/// The difficulty starts at the policy's <c>BaseDifficulty</c> and adds a bit (twice the work) as the client's address asks
/// for more challenges, as everyone together does, and (sign-in) as failures pile up, never above <c>MaxDifficulty</c>.
/// A solution only needs the difficulty its signed challenge says and at least <c>BaseDifficulty</c>: the difficulty was
/// decided for that address when the challenge was handed out.
/// Used answers are only remembered in memory, so every challenge is also signed with random bytes made when the portal
/// starts: after a restart, challenges handed out before it no longer check out, and an answer accepted before it can't be
/// used again.
/// </remarks>
internal sealed partial class BotCheckService(
    IBotCheckSettings settings, BotCheckKey key, BotCheckTracker tracker, TimeProvider time, ILogger<BotCheckService> logger, Metrics.PortalMetrics? metrics = null)
{
    public const int MinimumDifficulty = 10;
    public const int MaximumDifficulty = 26;

    /// <summary>How long a challenge can be solved and used.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    /// <summary>Challenges one address gets in <see cref="BotCheckTracker.VolumeWindow"/> before each doubling adds a bit.</summary>
    internal const int FreePerClient = 6;

    /// <summary>Challenges everyone together gets per minute before each doubling adds a bit.</summary>
    internal const int FreeGlobal = 60;

    /// <summary>Accepted solutions kept until their challenge expires; when full of live ones, new solutions are refused.</summary>
    internal const int MaxRemembered = 100_000;

    private const byte Version = 1;
    private const int NonceLength = 16;
    private const int PayloadLength = 3 + 8 + NonceLength;
    private const int MacLength = 32;
    private const int TokenBytes = PayloadLength + MacLength;
    private static readonly int TokenLength = Base64Url.GetEncodedLength(TokenBytes);

    // Ties challenges to this run of the portal, since the list of used answers doesn't survive a restart.
    private readonly byte[] _run = RandomNumberGenerator.GetBytes(16);
    private readonly Lock _usedGate = new();
    private readonly Dictionary<Guid, DateTimeOffset> _used = [];
    private bool _usedFull;

    /// <summary>A new challenge for <paramref name="purpose"/>, or null when the check is off.</summary>
    /// <exception cref="BotCheckUnavailableException">The signing key can't be read; the form can't be used for now.</exception>
    public async Task<BotChallenge?> IssueAsync(BotCheckPurpose purpose, string? client, CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken);
        if (!current.Enabled)
        {
            return null;
        }

        // The threshold only decides when sign-in starts asking (0: always); failures past it still make the check harder.
        var failuresBeyond = purpose == BotCheckPurpose.SignIn
            ? Math.Max(0L, (long)tracker.AddressFailures(client) - current.SignInAfterFailures)
            : 0L;
        byte[] secret;
        try
        {
            secret = key.Get();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BotCheckUnavailableException(ex);
        }

        var difficulty = Difficulty(current, tracker.ChallengeIssued(client), tracker.ChallengeIssuedGlobally(), failuresBeyond);
        return Create(purpose, difficulty, client, secret, time.GetUtcNow());
    }

    /// <summary>Checks a form's proof, using it up when it passes. Anything but <see cref="BotCheckOutcome.Passed"/> or
    /// <see cref="BotCheckOutcome.NotRequired"/> must be refused.</summary>
    public async Task<BotCheckOutcome> VerifyAsync(BotCheckPurpose purpose, string? client, BotCheckProof? proof, CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken);
        if (!current.Enabled)
        {
            return BotCheckOutcome.NotRequired;
        }

        BotCheckOutcome outcome;
        try
        {
            outcome = Check(purpose, client, proof, current, key.Get(), time.GetUtcNow());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            outcome = BotCheckOutcome.Unavailable;
        }

        metrics?.BotCheck(purpose, solved: outcome == BotCheckOutcome.Passed);
        if (outcome != BotCheckOutcome.Passed)
        {
            LogRefused(logger, purpose, client ?? "unknown", outcome);
        }

        return outcome;
    }

    /// <summary>True when the form may go on: the proof passed, or the check is off.</summary>
    public async Task<bool> PassesAsync(BotCheckPurpose purpose, string? client, BotCheckProof? proof, CancellationToken cancellationToken) =>
        await VerifyAsync(purpose, client, proof, cancellationToken) is BotCheckOutcome.Passed or BotCheckOutcome.NotRequired;

    /// <summary>
    /// Whether a sign-in needs the check: the check is on and the address or the username has had
    /// <c>SignInAfterFailures</c> recent failures (or it's 0). Without a username, only the address counts (the sign-in page).
    /// </summary>
    public async Task<bool> SignInNeedsCheckAsync(string? client, string? username, CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken);
        return current.Enabled &&
               (current.SignInAfterFailures == 0 ||
                tracker.AddressFailures(client) >= current.SignInAfterFailures ||
                tracker.UsernameFailures(username) >= current.SignInAfterFailures);
    }

    public void SignInFailed(string? client, string? username) => tracker.SignInFailed(client, username);

    public void SignedIn(string? username) => tracker.SignedIn(username);

    /// <summary>
    /// For a password tried without a session (the sign-in form, changing an expired password): true when no check is
    /// needed yet or <paramref name="proof"/> passes. Otherwise the try counts as a failure and the caller answers it like a
    /// wrong password, before asking the broker. The proof is only asked for when a check is needed.
    /// </summary>
    public async Task<bool> AdmitsPasswordTryAsync(string? client, string? username, Func<Task<BotCheckProof?>> proof, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(proof);
        if (!await SignInNeedsCheckAsync(client, username, cancellationToken) ||
            await PassesAsync(BotCheckPurpose.SignIn, client, await proof(), cancellationToken))
        {
            return true;
        }

        SignInFailed(client, username);
        return false;
    }

    /// <summary>
    /// <c>BaseDifficulty</c>, plus a bit for each doubling of the client's challenges past <see cref="FreePerClient"/>, of
    /// everyone's past <see cref="FreeGlobal"/> a minute, and one for every two sign-in failures past the threshold; at most
    /// <c>MaxDifficulty</c>.
    /// </summary>
    internal static int Difficulty(ProofOfWorkSettings settings, int fromClient, int global, long failuresBeyond)
    {
        var extra = (long)Doublings(fromClient, FreePerClient) + Doublings(global, FreeGlobal) + Math.Max(0L, failuresBeyond) / 2;
        var highest = Math.Max(settings.BaseDifficulty, settings.MaxDifficulty);
        return (int)Math.Clamp(settings.BaseDifficulty + extra, settings.BaseDifficulty, highest);
    }

    private static int Doublings(int count, int free) => count <= free ? 0 : 1 + BitOperations.Log2((uint)((count - 1) / free));

    internal BotChallenge Create(BotCheckPurpose purpose, int difficulty, string? client, byte[] key, DateTimeOffset now)
    {
        var expires = now + Lifetime;
        Span<byte> token = stackalloc byte[TokenBytes];
        token[0] = Version;
        token[1] = (byte)purpose;
        token[2] = checked((byte)difficulty);
        BinaryPrimitives.WriteInt64BigEndian(token[3..11], expires.ToUnixTimeSeconds());
        RandomNumberGenerator.Fill(token.Slice(11, NonceLength));
        Mac(key, token[..PayloadLength], client, token[PayloadLength..]);
        var expiresAt = DateTimeOffset.FromUnixTimeSeconds(expires.ToUnixTimeSeconds());
        return new BotChallenge(Base64Url.EncodeToString(token), Convert.ToHexStringLower(token.Slice(11, NonceLength)), difficulty, expiresAt, expiresAt - now);
    }

    internal BotCheckOutcome Check(BotCheckPurpose purpose, string? client, BotCheckProof? proof, ProofOfWorkSettings current, byte[] secret, DateTimeOffset now)
    {
        if (proof is not { Challenge: { Length: > 0 } challenge, Counter: { Length: > 0 } counterText })
        {
            return BotCheckOutcome.Missing;
        }

        Span<byte> token = stackalloc byte[TokenBytes];
        if (challenge.Length != TokenLength || !Base64Url.TryDecodeFromChars(challenge, token, out var written) || written != TokenBytes ||
            token[0] != Version || ParseCounter(counterText) is not { } counter)
        {
            return BotCheckOutcome.Malformed;
        }

        Span<byte> expected = stackalloc byte[MacLength];
        Mac(secret, token[..PayloadLength], client, expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, token[PayloadLength..]))
        {
            return BotCheckOutcome.BadSignature;
        }

        if (token[1] != (byte)purpose)
        {
            return BotCheckOutcome.WrongForm;
        }

        int difficulty = token[2];
        if (difficulty < current.BaseDifficulty || difficulty > MaximumDifficulty)
        {
            return BotCheckOutcome.WrongDifficulty;
        }

        var expires = BinaryPrimitives.ReadInt64BigEndian(token[3..11]);
        if (expires <= now.ToUnixTimeSeconds() || expires > now.ToUnixTimeSeconds() + (long)Lifetime.TotalSeconds + 60)
        {
            return BotCheckOutcome.Expired;
        }

        if (!Solves(token.Slice(11, NonceLength), counter, difficulty))
        {
            return BotCheckOutcome.WrongSolution;
        }

        return Remember(new Guid(token.Slice(11, NonceLength)), DateTimeOffset.FromUnixTimeSeconds(expires), now);
    }

    internal static bool Solves(ReadOnlySpan<byte> nonce, ulong counter, int difficulty)
    {
        Span<byte> message = stackalloc byte[NonceLength + 8];
        nonce.CopyTo(message);
        BinaryPrimitives.WriteUInt64BigEndian(message[NonceLength..], counter);
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(message, hash);
        return LeadingZeroBits(hash) >= difficulty;
    }

    internal static int LeadingZeroBits(ReadOnlySpan<byte> hash)
    {
        var bits = 0;
        foreach (var value in hash)
        {
            if (value != 0)
            {
                return bits + BitOperations.LeadingZeroCount((uint)value) - 24;
            }

            bits += 8;
        }

        return bits;
    }

    /// <summary>Plain decimal digits only, without a sign, spaces or leading zeros, and no more than fits in 64 bits.</summary>
    private static ulong? ParseCounter(string text) =>
        text.Length <= 20 && text.All(char.IsAsciiDigit) && (text.Length == 1 || text[0] != '0') &&
        ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            ? value
            : null;

    private void Mac(byte[] secret, ReadOnlySpan<byte> payload, string? client, Span<byte> destination)
    {
        var address = Encoding.UTF8.GetBytes(BotCheckTracker.ClientKey(client));
        var input = new byte[payload.Length + _run.Length + 1 + address.Length];
        payload.CopyTo(input);
        _run.CopyTo(input.AsSpan(payload.Length));
        input[payload.Length + _run.Length] = (byte)'|';
        address.CopyTo(input.AsSpan(payload.Length + _run.Length + 1));
        HMACSHA256.HashData(secret, input, destination);
    }

    /// <summary>Uses the solution up, in one step with checking it wasn't used before.</summary>
    private BotCheckOutcome Remember(Guid nonce, DateTimeOffset expires, DateTimeOffset now)
    {
        lock (_usedGate)
        {
            if (_used.TryGetValue(nonce, out var until) && until > now)
            {
                return BotCheckOutcome.Replayed;
            }

            if (_used.Count >= MaxRemembered)
            {
                foreach (var stale in _used.Where(entry => entry.Value <= now).Select(entry => entry.Key).ToList())
                {
                    _used.Remove(stale);
                }

                if (_used.Count >= MaxRemembered)
                {
                    if (!_usedFull)
                    {
                        LogReplayListFull(logger);
                    }

                    _usedFull = true;
                    return BotCheckOutcome.ReplayListFull;
                }
            }

            _usedFull = false;
            _used[nonce] = expires;
            return BotCheckOutcome.Passed;
        }
    }

    [LoggerMessage(EventId = 1400, Level = LogLevel.Information, Message = "Bot check refused for {Form} from {Client}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, BotCheckPurpose form, string client, BotCheckOutcome reason);

    [LoggerMessage(EventId = 1401, Level = LogLevel.Warning, Message = "The bot check remembers too many recent solutions, so new ones are refused until older ones expire.")]
    private static partial void LogReplayListFull(ILogger logger);
}
