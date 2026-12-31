using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Sign-ins waiting for a code from an authenticator app (or for one to be set up): who proved their password (or Entra
/// sign-in), how and when, bound to the portal session that will get the ticket. Kept in memory for <see cref="Lifetime"/>,
/// by a hash of a random token; each allows <see cref="MaxAttempts"/> wrong codes and finishes once.
/// </summary>
public sealed class SignInChallenges(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    public const int MaxAttempts = 5;

    /// <summary>
    /// A first proof this recent was made for this sign-in (a password always; a Microsoft one unless it was single sign-on),
    /// so the code finishes it. Room for the way back from Microsoft and for clocks. A Microsoft sign-in (single sign-on or
    /// not) that's older than this never counts as new. One within it only counts as the code's time for the app's
    /// <c>auth_time</c>: a demanded new sign-in (<c>prompt=login</c>) is also judged by the first proof's own time
    /// (<see cref="Ship.Channel.OidcIdTokenRequest.SignedInWithin"/>).
    /// </summary>
    public static readonly TimeSpan NewProof = TimeSpan.FromMinutes(2);

    internal const int MaxTracked = 100_000;
    private const string Prefix = "c1.";

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Pending> _pending = new(StringComparer.Ordinal);

    /// <summary>A waiting sign-in. <see cref="SetupSecret"/> is the new secret once a setup has started.</summary>
    /// <param name="ProvenMfa">The first proof already included a second factor the policy trusts (an Entra token whose amr says mfa).</param>
    /// <param name="JustProven">The first proof was at most <see cref="NewProof"/> old when the sign-in started waiting.</param>
    /// <param name="Passkey">A passkey may finish it instead of a code.</param>
    public sealed record Pending(
        string Sid, string SamAccountName, string Method, DateTimeOffset? SignedInAt, byte[] SessionHash, bool Setup, DateTimeOffset ExpiresAt, bool ProvenMfa = false,
        bool JustProven = false, bool Passkey = false)
    {
        public byte[]? SetupSecret { get; set; }

        /// <summary>The passkey request the browser was given, until its answer is checked (once).</summary>
        public Ship.WebAuthn.PasskeyAssertionStart? PasskeyStart { get; set; }

        public int WrongAttempts { get; set; }

        public override string ToString() => $"{nameof(Pending)} {{ SamAccountName = {SamAccountName}, Setup = {Setup} }}";
    }

    /// <returns>The token, or null when the table is full of live sign-ins (refused rather than evicting one).</returns>
    public (string Token, DateTimeOffset ExpiresAt)? Issue(
        DirectoryAccount account, string portalSessionId, string method, DateTimeOffset? signedInAt, bool setup, bool provenMfa = false, bool passkey = false)
    {
        ArgumentNullException.ThrowIfNull(account);
        var now = timeProvider.GetUtcNow();
        var token = Prefix + Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var pending = new Pending(
            account.Sid, account.SamAccountName, method, signedInAt, HashSession(portalSessionId), setup, now + Lifetime, provenMfa,
            JustProven: signedInAt is { } at && now - at <= NewProof, Passkey: passkey && !setup);
        lock (_gate)
        {
            if (_pending.Count >= MaxTracked)
            {
                foreach (var stale in _pending.Where(pair => pair.Value.ExpiresAt <= now).Select(pair => pair.Key).ToList())
                {
                    _pending.Remove(stale);
                }

                if (_pending.Count >= MaxTracked)
                {
                    return null;
                }
            }

            _pending[Key(token)] = pending;
        }

        return (token, pending.ExpiresAt);
    }

    /// <summary>The waiting sign-in for <paramref name="token"/>, if it's current and belongs to <paramref name="portalSessionId"/>.</summary>
    public Pending? Find(string? token, string? portalSessionId)
    {
        if (token is not { Length: > 3 and <= 128 } || !token.StartsWith(Prefix, StringComparison.Ordinal) || string.IsNullOrEmpty(portalSessionId))
        {
            return null;
        }

        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_pending.TryGetValue(Key(token), out var pending))
            {
                return null;
            }

            if (pending.ExpiresAt <= now)
            {
                _pending.Remove(Key(token));
                return null;
            }

            return CryptographicOperations.FixedTimeEquals(pending.SessionHash, HashSession(portalSessionId)) ? pending : null;
        }
    }

    /// <summary>
    /// A copy of the secret being set up for a sign-in that must set one up; the same one every time it's asked for. The
    /// caller wipes its copy; ending the sign-in meanwhile can't change it.
    /// </summary>
    public byte[] SetupSecretFor(Pending pending)
    {
        ArgumentNullException.ThrowIfNull(pending);
        lock (_gate)
        {
            return [.. pending.SetupSecret ??= Authenticators.NewSecret()];
        }
    }

    /// <summary>A copy of the secret being set up, or null when the set-up hasn't started (or the sign-in ended).</summary>
    public byte[]? SetupSecretCopy(string token, Pending pending)
    {
        ArgumentNullException.ThrowIfNull(pending);
        lock (_gate)
        {
            return _pending.TryGetValue(Key(token), out var current) && ReferenceEquals(current, pending) && pending.SetupSecret is { } secret ? [.. secret] : null;
        }
    }

    /// <summary>Keeps the passkey request given to the browser for this sign-in, replacing an earlier one. False once it ended.</summary>
    public bool SetPasskeyStart(string token, Pending pending, Ship.WebAuthn.PasskeyAssertionStart start)
    {
        ArgumentNullException.ThrowIfNull(pending);
        lock (_gate)
        {
            if (!_pending.TryGetValue(Key(token), out var current) || !ReferenceEquals(current, pending))
            {
                return false;
            }

            pending.PasskeyStart = start;
            return true;
        }
    }

    /// <summary>The passkey request given to the browser, taken: each is checked once, whether or not the answer works.</summary>
    public Ship.WebAuthn.PasskeyAssertionStart? TakePasskeyStart(string token, Pending pending)
    {
        ArgumentNullException.ThrowIfNull(pending);
        lock (_gate)
        {
            if (!_pending.TryGetValue(Key(token), out var current) || !ReferenceEquals(current, pending))
            {
                return null;
            }

            var start = pending.PasskeyStart;
            pending.PasskeyStart = null;
            return start;
        }
    }

    /// <summary>Ends every sign-in waiting to set one up for the account: it has one now, so they'd replace it.</summary>
    public void ForgetSetupsFor(string sid)
    {
        lock (_gate)
        {
            foreach (var (key, pending) in _pending.Where(pair => pair.Value.Setup && string.Equals(pair.Value.Sid, sid, StringComparison.OrdinalIgnoreCase)).ToList())
            {
                _pending.Remove(key);
                if (pending.SetupSecret is { } secret)
                {
                    CryptographicOperations.ZeroMemory(secret);
                }
            }
        }
    }

    /// <summary>Counts a wrong code. True when that was the last one allowed, and the sign-in is gone.</summary>
    public bool RecordWrongAttempt(string token, Pending pending)
    {
        ArgumentNullException.ThrowIfNull(pending);
        lock (_gate)
        {
            if (++pending.WrongAttempts < MaxAttempts)
            {
                return false;
            }

            Forget(token, pending);
            return true;
        }
    }

    /// <summary>Ends the waiting sign-in (finished, or given up) and wipes any secret being set up.</summary>
    public bool Complete(string token, Pending pending)
    {
        ArgumentNullException.ThrowIfNull(pending);
        lock (_gate)
        {
            return Forget(token, pending);
        }
    }

    private bool Forget(string token, Pending pending)
    {
        var removed = _pending.Remove(Key(token), out var existing) && ReferenceEquals(existing, pending);
        if (pending.SetupSecret is { } secret)
        {
            CryptographicOperations.ZeroMemory(secret);
        }

        return removed;
    }

    private static string Key(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private static byte[] HashSession(string portalSessionId) => SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId));
}
