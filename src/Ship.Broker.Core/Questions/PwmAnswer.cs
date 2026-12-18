using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// One answer as ldapchai stores it, checked exactly the way ldapchai's <c>Answer.testAnswer</c> does:
/// <list type="bullet">
/// <item>The typed answer is normalized like PWM: Java <c>trim()</c>, then <c>toLowerCase()</c> when the set is
/// case-insensitive (<see cref="AnswerText.NormalizeLikePwm"/>). Text becomes bytes as UTF-8.</item>
/// <item><c>PBKDF2</c>, <c>PBKDF2_SHA256</c>, <c>PBKDF2_SHA512</c> (<c>PBKDF2Answer</c>): PBKDF2 with HMAC-SHA1, -SHA256 or
/// -SHA512 over the normalized answer, with the <c>salt</c> attribute's text (UTF-8) as salt, <c>hashcount</c>
/// iterations, and 64, 128 or 192 bytes of output, base64-encoded.</item>
/// <item><c>MD5</c>, <c>SHA1</c>, <c>SHA1_SALT</c>, <c>SHA256_SALT</c>, <c>SHA512_SALT</c> (<c>HashSaltAnswer</c>): the
/// digest of salt text + normalized answer, repeated <c>hashcount</c> times on its own output when the stored value starts
/// with "B:" (version B), or once without a prefix (version A, which had a bug that ignored the count).</item>
/// <item><c>TEXT</c>: the answer itself, compared ignoring case when the set is case-insensitive.</item>
/// <item><c>BCRYPT</c> and <c>SCRYPT</c> can't be checked here; those answers never match.</item>
/// </list>
/// </summary>
public sealed class PwmAnswer : StoredAnswer
{
    private const int MaxIterations = 10_000_000;

    private readonly string _format;
    private readonly string _value;
    private readonly string _salt;
    private readonly int _hashCount;
    private readonly bool _caseInsensitive;

    internal PwmAnswer(string format, string value, string salt, int hashCount, bool caseInsensitive)
    {
        _format = format;
        _value = value;
        _salt = salt;
        _hashCount = hashCount;
        _caseInsensitive = caseInsensitive;
    }

    public override string Format => _format;

    public override bool IsSupported => _format switch
    {
        "TEXT" => _value.Length > 0,
        "PBKDF2" or "PBKDF2_SHA256" or "PBKDF2_SHA512" => _hashCount is > 0 and <= MaxIterations && Decode(_value) is not null,
        "MD5" or "SHA1" or "SHA1_SALT" or "SHA256_SALT" or "SHA512_SALT" => _hashCount is > 0 and <= MaxIterations && Digest() is { Version: "A" or "B" } digest && Decode(digest.Hash) is not null,
        _ => false,
    };

    /// <summary>
    /// PBKDF2 runs its iterations once per block of output (SHA-512: 3 blocks for 192 bytes; SHA-256: 4 for 128; SHA-1: 4
    /// for 64), each counted as a SHA-512 one; a digest round costs less than that and counts as one.
    /// </summary>
    public override long Cost => !IsSupported ? 0 : _format switch
    {
        "TEXT" => 1,
        "PBKDF2" or "PBKDF2_SHA256" => 4L * _hashCount,
        "PBKDF2_SHA512" => 3L * _hashCount,
        _ => Digest().Version == "B" ? _hashCount : 1,
    };

    public static PwmAnswer FromXml(XElement answer, bool caseInsensitive)
    {
        ArgumentNullException.ThrowIfNull(answer);
        var hashCount = int.TryParse((string?)answer.Attribute("hashcount"), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var count) ? count : 1;
        return new PwmAnswer((string?)answer.Attribute("format") ?? "TEXT", answer.Value, (string?)answer.Attribute("salt") ?? string.Empty, hashCount, caseInsensitive);
    }

    public override bool Matches(string answer, IAnswerPepper pepper)
    {
        ArgumentNullException.ThrowIfNull(answer);
        if (!IsSupported)
        {
            return false;
        }

        var normalized = AnswerText.NormalizeLikePwm(answer, _caseInsensitive);
        if (_format == "TEXT")
        {
            // TextAnswer: equalsIgnoreCase or equals on the stored text.
            var stored = _caseInsensitive ? _value.ToUpperInvariant() : _value;
            var typed = _caseInsensitive ? normalized.ToUpperInvariant() : normalized;
            return CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(stored)), SHA256.HashData(Encoding.UTF8.GetBytes(typed)));
        }

        var expected = _format.StartsWith("PBKDF2", StringComparison.Ordinal) ? Decode(_value)! : Decode(Digest().Hash)!;
        var actual = _format.StartsWith("PBKDF2", StringComparison.Ordinal) ? Pbkdf2(normalized) : HashSalt(normalized);
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    private byte[] Pbkdf2(string normalized)
    {
        var (algorithm, length) = _format switch
        {
            "PBKDF2" => (HashAlgorithmName.SHA1, 64),
            "PBKDF2_SHA256" => (HashAlgorithmName.SHA256, 128),
            _ => (HashAlgorithmName.SHA512, 192),
        };
        return Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(normalized), Encoding.UTF8.GetBytes(_salt), _hashCount, algorithm, length);
    }

    private byte[] HashSalt(string normalized)
    {
        var bytes = Encoding.UTF8.GetBytes(_salt + normalized);
        var rounds = Digest().Version == "B" ? _hashCount : 1;
        for (var i = 0; i < rounds; i++)
        {
#pragma warning disable CA5350, CA5351 // Only to check answers PWM already stored this way; SHIP never stores them so.
            bytes = _format switch
            {
                "MD5" => MD5.HashData(bytes),
                "SHA1" or "SHA1_SALT" => SHA1.HashData(bytes),
                "SHA256_SALT" => SHA256.HashData(bytes),
                _ => SHA512.HashData(bytes),
            };
#pragma warning restore CA5350, CA5351
        }

        return bytes;
    }

    // HashSaltAnswer stores "B:<base64>" (version B); a value without a version is version A.
    private (string Hash, string Version) Digest()
    {
        var colon = _value.IndexOf(':', StringComparison.Ordinal);
        return colon < 0 ? (_value, "A") : (_value[(colon + 1)..], _value[..colon]);
    }

    private static byte[]? Decode(string base64)
    {
        try
        {
            return base64.Length == 0 ? null : Convert.FromBase64String(base64.Trim());
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
