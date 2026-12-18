using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ship.Broker.Core.DirectoryText;

namespace Ship.Broker.Core.Admin;

/// <summary>A LAPS password as Windows LAPS stores it (<c>{"n":account,"t":hex FILETIME,"p":password}</c>), or legacy LAPS's plain value.</summary>
public sealed record LapsValue(string? Account, string Password, DateTimeOffset? Updated)
{
    public override string ToString() => $"{nameof(LapsValue)} {{ Account = {Account}, Updated = {Updated} }}";
}

/// <summary>
/// Reading LAPS and BitLocker values. Anything that doesn't look exactly like what Windows writes is refused (null), never
/// guessed at.
/// </summary>
public static partial class AdminSecretText
{
    public const string WindowsLapsExpiry = "msLAPS-PasswordExpirationTime";
    public const string WindowsLapsPassword = "msLAPS-Password";
    public const string WindowsLapsEncryptedPassword = "msLAPS-EncryptedPassword";
    public const string LegacyLapsExpiry = "ms-Mcs-AdmPwdExpirationTime";
    public const string LegacyLapsPassword = "ms-Mcs-AdmPwd";
    public const string RecoveryClass = "msFVE-RecoveryInformation";
    public const string RecoveryGuid = "msFVE-RecoveryGuid";
    public const string RecoveryPassword = "msFVE-RecoveryPassword";

    /// <summary>Windows LAPS passwords are at most 64 characters and passphrases at most 10 words; anything far longer isn't one.</summary>
    private const int MaxPasswordLength = 512;
    private const int MaxAccountLength = 256;

    // msLAPS-EncryptedPassword starts with the time it was set (high and low halves of a FILETIME), the length of the
    // DPAPI-NG blob that follows, and four reserved bytes.
    private const int EncryptedHeaderLength = 16;

    /// <summary>The DPAPI-NG blob inside an msLAPS-EncryptedPassword value, and when it was set; null when the value isn't one.</summary>
    public static (byte[] Blob, DateTimeOffset? Updated)? LapsEncryptedBlob(byte[]? value)
    {
        if (value is not { Length: > EncryptedHeaderLength })
        {
            return null;
        }

        var size = BinaryPrimitives.ReadUInt32LittleEndian(value.AsSpan(8, 4));
        if (size == 0 || size > (uint)(value.Length - EncryptedHeaderLength))
        {
            return null;
        }

        var fileTime = ((long)BinaryPrimitives.ReadUInt32LittleEndian(value.AsSpan(0, 4)) << 32) | BinaryPrimitives.ReadUInt32LittleEndian(value.AsSpan(4, 4));
        return (value.AsSpan(EncryptedHeaderLength, (int)size).ToArray(), AdminObjectText.FileTime(fileTime));
    }

    /// <summary>A decrypted msLAPS-EncryptedPassword (UTF-16, possibly ending in NULs). Clears its own copies.</summary>
    public static LapsValue? ParseLapsUtf16(ReadOnlySpan<byte> plaintext)
    {
        var chars = MemoryMarshal.Cast<byte, char>(plaintext[..(plaintext.Length & ~1)]);
        chars = chars.TrimEnd('\0');
        var buffer = new byte[Encoding.UTF8.GetMaxByteCount(chars.Length)];
        try
        {
            var count = Encoding.UTF8.GetBytes(chars, buffer);
            return ParseLapsJson(buffer.AsSpan(0, count));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>A Windows LAPS value (msLAPS-Password, or a decrypted msLAPS-EncryptedPassword) from its UTF-8 JSON.</summary>
    public static LapsValue? ParseLapsJson(ReadOnlySpan<byte> json)
    {
        json = json.TrimEnd((byte)0);
        string? account = null, time = null, password = null;
        try
        {
            var reader = new Utf8JsonReader(json, new JsonReaderOptions { CommentHandling = JsonCommentHandling.Disallow });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    return null;
                }

                var name = reader.GetString();
                if (!reader.Read())
                {
                    return null;
                }

                if (name is "n" or "t" or "p")
                {
                    // A name twice is ambiguous: which password is the real one?
                    if (reader.TokenType != JsonTokenType.String || (name == "n" ? account : name == "t" ? time : password) is not null)
                    {
                        return null;
                    }

                    var value = reader.GetString();
                    if (name == "n")
                    {
                        account = value;
                    }
                    else if (name == "t")
                    {
                        time = value;
                    }
                    else
                    {
                        password = value;
                    }
                }
                else
                {
                    reader.Skip();
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject || reader.Read())
            {
                return null;
            }
        }
        catch (JsonException)
        {
            return null;
        }

        if (!IsPassword(password) || (account is not null && (account.Length > MaxAccountLength || account.Any(char.IsControl))))
        {
            return null;
        }

        var updated = long.TryParse(time, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var fileTime) ? AdminObjectText.FileTime(fileTime) : null;
        return new LapsValue(string.IsNullOrWhiteSpace(account) ? null : account, password!, updated);
    }

    /// <summary>A legacy LAPS value (ms-Mcs-AdmPwd): the password itself.</summary>
    public static LapsValue? ParseLegacyLaps(ReadOnlySpan<byte> value)
    {
        string password;
        try
        {
            password = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(value);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }

        return IsPassword(password) ? new LapsValue(null, password, null) : null;
    }

    /// <summary>A BitLocker recovery password: eight groups of six digits.</summary>
    public static bool IsRecoveryPassword(string? value) => value is not null && RecoveryPasswordShape().IsMatch(value);

    /// <summary>
    /// What an msFVE-RecoveryInformation name says: when the key was backed up and its key ID
    /// (<c>2026-01-15T10:11:12-06:00{6A0F1B2C-...}</c>).
    /// </summary>
    public static (DateTimeOffset? Added, Guid? KeyId) ParseRecoveryName(string? name)
    {
        var brace = name?.IndexOf('{', StringComparison.Ordinal) ?? -1;
        if (name is null || brace < 0)
        {
            return (null, null);
        }

        DateTimeOffset? added = DateTimeOffset.TryParseExact(name[..brace], "yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time) ? time : null;
        Guid? keyId = Guid.TryParseExact(name[brace..], "B", out var guid) ? guid : null;
        return (added, keyId);
    }

    /// <summary>
    /// A key ID as typed in the search: its first 8 characters, or the whole ID (braces optional), in upper case as the
    /// recovery object's name has it; null when it's neither.
    /// </summary>
    public static string? KeyIdQuery(string? text)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text) || text.Length > 40)
        {
            return null;
        }

        if (text.StartsWith('{') && text.EndsWith('}'))
        {
            text = text[1..^1];
        }

        if (text.Length == 8 && text.All(char.IsAsciiHexDigit))
        {
            return text.ToUpperInvariant();
        }

        return Guid.TryParseExact(text, "D", out var guid) ? guid.ToString("D").ToUpperInvariant() : null;
    }

    /// <summary>Recovery information objects, all of them or those whose key ID starts with <paramref name="keyIdQuery"/> (from <see cref="KeyIdQuery"/>).</summary>
    public static string RecoveryFilter(string? keyIdQuery) => keyIdQuery is null
        ? $"(objectClass={RecoveryClass})"
        : $"(&(objectClass={RecoveryClass})(name=*{{{LdapFilter.Escape(keyIdQuery)}*))";

    /// <summary>Whether a recovery object's name holds a key ID starting with <paramref name="keyIdQuery"/>.</summary>
    public static bool NameMatches(string? name, string keyIdQuery) =>
        name?.Contains("{" + keyIdQuery, StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Computers with exactly these distinguished names.</summary>
    public static string ComputersFilter(IReadOnlyCollection<string> distinguishedNames)
    {
        ArgumentNullException.ThrowIfNull(distinguishedNames);
        var terms = string.Concat(distinguishedNames.Select(dn => $"(distinguishedName={LdapFilter.Escape(dn)})"));
        return $"(&(objectCategory=computer)(|{terms}))";
    }

    private static bool IsPassword(string? password) =>
        !string.IsNullOrEmpty(password) && password.Length <= MaxPasswordLength && !password.Any(char.IsControl);

    [GeneratedRegex(@"\A[0-9]{6}(-[0-9]{6}){7}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RecoveryPasswordShape();
}
