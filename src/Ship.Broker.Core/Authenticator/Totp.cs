using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Time-based one-time passwords (RFC 6238): HMAC-SHA1 over the number of 30-second steps since 1970, six digits, as every
/// common authenticator app (and PWM) does it.
/// </summary>
public static class Totp
{
    public const int Digits = 6;
    public const int PeriodSeconds = 30;

    /// <summary>Steps either side of now that still count, for clocks that are a little off.</summary>
    public const int AllowedSkew = 1;

    /// <summary>The time step <paramref name="time"/> falls in.</summary>
    public static long StepAt(DateTimeOffset time) => time.ToUnixTimeSeconds() / PeriodSeconds;

    /// <summary>The code for one time step (RFC 4226 dynamic truncation), zero-padded to <paramref name="digits"/>.</summary>
    public static string Compute(ReadOnlySpan<byte> secret, long step, int digits = Digits)
    {
        Span<byte> counter = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, step);
        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
#pragma warning disable CA5350 // RFC 6238 and every authenticator app use HMAC-SHA1; it isn't relied on for collision resistance here.
        HMACSHA1.HashData(secret, counter, hash);
#pragma warning restore CA5350
        var offset = hash[^1] & 0x0f;
        var binary = ((hash[offset] & 0x7f) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        var modulo = 1;
        for (var i = 0; i < digits; i++)
        {
            modulo *= 10;
        }

        return (binary % modulo).ToString(CultureInfo.InvariantCulture).PadLeft(digits, '0');
    }

    /// <summary>
    /// The time step whose code <paramref name="code"/> is, within <see cref="AllowedSkew"/> steps of <paramref name="now"/>,
    /// or null. Compares in constant time and checks every step, so the timing doesn't say which one matched.
    /// </summary>
    public static long? Match(ReadOnlySpan<byte> secret, string? code, DateTimeOffset now)
    {
        if (code is not { Length: Digits } || !code.All(char.IsAsciiDigit))
        {
            return null;
        }

        var typed = Encoding.ASCII.GetBytes(code);
        var current = StepAt(now);
        long? matched = null;
        for (var step = current - AllowedSkew; step <= current + AllowedSkew; step++)
        {
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Compute(secret, step)), typed))
            {
                matched ??= step;
            }
        }

        return matched;
    }

    /// <summary>The six digits someone typed (spaces and dashes removed), when that's all it is; otherwise null.</summary>
    public static string? Normalize(string? typed)
    {
        if (typed is null || typed.Length > 32)
        {
            return null;
        }

        var digits = new string([.. typed.Where(c => c is not (' ' or '-'))]);
        return digits.Length == Digits && digits.All(char.IsAsciiDigit) ? digits : null;
    }
}
