using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// PWM's <c>pwmOtpSecret</c>, as PWM reads it (<c>AbstractOtpOperator.decomposeOtpAttribute</c>, tried in this order): its JSON
/// (Gson's <c>OTPUserRecord</c>), an <c>otpauth://</c> URL, PAM text (google-authenticator's file), or a bare base32
/// secret. SHIP writes only the JSON, exactly as PWM's default <c>PWM</c> storage format does: recovery codes as
/// <see cref="Rounds"/> rounds of SHA1 over a 32-character salt followed by the code, in base64. Values PWM encrypted with
/// its own key (<c>otp.secret.encrypt</c>) can't be read.
/// </summary>
public static partial class PwmOtpFormat
{
    /// <summary>PWM's default <c>otp.recoveryHash.iterations</c>.</summary>
    public const int Rounds = 1000;

    /// <summary>PWM's default <c>otp.recoveryHash.method</c>.</summary>
    public const string Method = "SHA1";

    private const int SaltLength = 32;
    private const int MaxValueLength = 16 * 1024;
    private const string SaltAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    // Gson with PWM's GENERIC_GSON: HTML escaping off, nulls left out.
    private static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>
    /// The authenticator in a value PWM wrote, or null when it isn't in one of PWM's formats.
    /// </summary>
    /// <exception cref="FormatException">It looks like PWM's JSON but can't be used (no secret, or a counter-based HOTP secret).</exception>
    public static AuthenticatorRecord? Read(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxValueLength)
        {
            return null;
        }

        var text = value.Trim();
        if (text.StartsWith('{'))
        {
            return ReadJson(text);
        }

        if (OtpUrl().Match(text) is { Success: true } url)
        {
            return url.Groups[1].Value == "totp" && Base32.Decode(url.Groups[3].Value) is { Length: > 0 } secret
                ? new AuthenticatorRecord(secret, null, [], OtpFormat.Pwm, PwmIdentifier: Uri.UnescapeDataString(url.Groups[2].Value))
                : throw new FormatException("PWM stored a counter-based (HOTP) authenticator, which SHIP doesn't support.");
        }

        var lines = text.Split(["\r\n", "\n", "\r"], StringSplitOptions.None);
        if (lines.Length >= 2 && Base32Secret().IsMatch(lines[0]))
        {
            return ReadPam(lines);
        }

        return Base32Secret().IsMatch(text) && Base32.Decode(text) is { Length: > 0 } bare
            ? new AuthenticatorRecord(bare, null, [], OtpFormat.Pwm)
            : null;
    }

    /// <summary>PWM's JSON for <paramref name="record"/>, with its recovery codes hashed the way PWM hashes them.</summary>
    public static string Write(AuthenticatorRecord record, string identifier, DateTimeOffset timestamp)
    {
        ArgumentNullException.ThrowIfNull(record);
        var hash = record.PwmHash;
        var wire = new Dictionary<string, object?>
        {
            ["timestamp"] = (record.CreatedAt ?? timestamp).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["identifier"] = record.PwmIdentifier ?? identifier,
            ["secret"] = Base32.Encode(record.Secret),
            ["recoveryCodes"] = record.RecoveryCodes.Select(code => new Dictionary<string, object> { ["hashCode"] = code.Hash, ["used"] = code.Used }).ToList(),
            ["recoveryInfo"] = hash is null ? null : new Dictionary<string, object?> { ["salt"] = hash.Salt, ["hashMethod"] = hash.Method, ["hashCount"] = hash.Count }
                .Where(pair => pair.Value is not null).ToDictionary(),
            ["attemptCount"] = 0,
            ["type"] = "TOTP",
            ["version"] = "1",
        };
        return JsonSerializer.Serialize(wire.Where(pair => pair.Value is not null).ToDictionary(), Json);
    }

    /// <summary>A new salt, method and round count, like PWM creates for each authenticator.</summary>
    public static PwmRecoveryHash NewHash() => new(RandomNumberGenerator.GetString(SaltAlphabet, SaltLength), Method, Rounds);

    /// <summary>
    /// PWM's <c>doRecoveryHash</c>: the salt (trimmed) and the code (trimmed) as UTF-8, digested <see cref="PwmRecoveryHash.Count"/>
    /// times, in base64.
    /// </summary>
    public static string Hash(string code, PwmRecoveryHash how)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(how);
        var bytes = Encoding.UTF8.GetBytes((how.Salt is null ? string.Empty : how.Salt.Trim()) + code.Trim());
        for (var i = 0; i < how.Count; i++)
        {
            bytes = Digest(how.Method, bytes);
        }

        return Convert.ToBase64String(bytes);
    }

    /// <summary>Whether <paramref name="typed"/> is the code behind <paramref name="stored"/>, the way PWM compares: the stored text itself or its hash.</summary>
    public static bool Matches(StoredRecoveryCode stored, string typed, PwmRecoveryHash? how)
    {
        ArgumentNullException.ThrowIfNull(stored);
        var candidates = new List<string> { typed.Trim() };
        if (how is not null)
        {
            candidates.Add(Hash(typed, how));
        }

        var match = false;
        foreach (var candidate in candidates)
        {
            match |= CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(stored.Hash), Encoding.UTF8.GetBytes(candidate));
        }

        return match;
    }

    private static AuthenticatorRecord ReadJson(string text)
    {
        JsonElement root;
        try
        {
            root = JsonElement.Parse(text);
        }
        catch (JsonException ex)
        {
            throw new FormatException("PWM's authenticator JSON is damaged.", ex);
        }

        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("PWM's authenticator JSON is damaged.");
        }

        var type = String(root, "type");
        if (type is not (null or "TOTP"))
        {
            throw new FormatException("PWM stored a counter-based (HOTP) authenticator, which SHIP doesn't support.");
        }

        if (Base32.Decode(String(root, "secret")) is not { Length: > 0 } secret)
        {
            throw new FormatException("PWM's authenticator has no usable secret (it may be encrypted with PWM's own key).");
        }

        DateTimeOffset? created = DateTimeOffset.TryParse(String(root, "timestamp"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ? at : null;
        var codes = new List<StoredRecoveryCode>();
        if (root.TryGetProperty("recoveryCodes", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in list.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object && String(item, "hashCode") is { Length: > 0 } hashCode)
                {
                    codes.Add(new StoredRecoveryCode(hashCode, item.TryGetProperty("used", out var used) && used.ValueKind == JsonValueKind.True));
                }
            }
        }

        PwmRecoveryHash? how = null;
        if (root.TryGetProperty("recoveryInfo", out var info) && info.ValueKind == JsonValueKind.Object)
        {
            var count = info.TryGetProperty("hashCount", out var rounds) && rounds.TryGetInt32(out var parsed) ? parsed : 0;
            how = new PwmRecoveryHash(String(info, "salt"), String(info, "hashMethod"), Math.Clamp(count, 0, 100_000));
        }

        return new AuthenticatorRecord(secret, created, codes, OtpFormat.Pwm, how, String(root, "identifier"));
    }

    // PWM's OTPPamUtil: the secret, option lines starting with a quote, and 8-digit recovery codes stored as they are.
    private static AuthenticatorRecord ReadPam(string[] lines)
    {
        var codes = new List<StoredRecoveryCode>();
        foreach (var line in lines.Skip(1))
        {
            if (line.StartsWith("\" ", StringComparison.Ordinal) && line[2..].Trim().StartsWith("HOTP_COUNTER", StringComparison.Ordinal))
            {
                throw new FormatException("PWM stored a counter-based (HOTP) authenticator, which SHIP doesn't support.");
            }

            if (line.Length == 8 && line.All(char.IsAsciiDigit))
            {
                codes.Add(new StoredRecoveryCode(line, false));
            }
        }

        return Base32.Decode(lines[0]) is { Length: > 0 } secret
            ? new AuthenticatorRecord(secret, null, codes, OtpFormat.Pwm, codes.Count > 0 ? new PwmRecoveryHash(null, null, 0) : null)
            : throw new FormatException("PWM's authenticator has no usable secret.");
    }

    private static string? String(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

#pragma warning disable CA5350, CA5351 // PWM's recovery codes are stored with these digests; SHIP only checks them, and writes SHA1 because PWM must read it.
    private static byte[] Digest(string? method, byte[] input) => (method?.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant() ?? Method) switch
    {
        "SHA1" or "SHA" => SHA1.HashData(input),
        "SHA256" => SHA256.HashData(input),
        "SHA384" => SHA384.HashData(input),
        "SHA512" => SHA512.HashData(input),
        "MD5" => MD5.HashData(input),
        _ => throw new FormatException($"PWM hashed the recovery codes with {method}, which SHIP doesn't know."),
    };
#pragma warning restore CA5350, CA5351

    // PWM's own patterns: a 16-character base32 secret (10 bytes), as PWM creates them.
    [GeneratedRegex("^[A-Z2-7=]{16}$", RegexOptions.CultureInvariant)]
    private static partial Regex Base32Secret();

    [GeneratedRegex(@"^otpauth://(totp|hotp)/(.*)\?secret=([A-Z2-7=]{16})$", RegexOptions.CultureInvariant)]
    private static partial Regex OtpUrl();
}
