using System.Globalization;
using System.Text;

namespace Ship.Broker.Core.DirectoryText;

/// <summary>Distinguished names as text: splitting into RDNs and comparing them the way LDAP servers do for SHIP's needs.</summary>
public static class LdapDn
{
    // Attribute types written as OIDs, as the names Active Directory and OpenLDAP return.
    private static readonly Dictionary<string, string> TypeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["2.5.4.3"] = "cn",
        ["2.5.4.6"] = "c",
        ["2.5.4.7"] = "l",
        ["2.5.4.8"] = "st",
        ["2.5.4.10"] = "o",
        ["2.5.4.11"] = "ou",
        ["0.9.2342.19200300.100.1.1"] = "uid",
        ["0.9.2342.19200300.100.1.25"] = "dc",
    };

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The RDNs of <paramref name="distinguishedName"/>, split at unescaped commas and trimmed.</summary>
    public static List<string> Split(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        return [.. SplitUnescaped(distinguishedName, ',').Select(TrimUnescaped)];
    }

    // Spaces around a part are insignificant, except an escaped one at its end ("CN=Ann\ " keeps it).
    private static string TrimUnescaped(string part)
    {
        part = part.TrimStart();
        var end = part.Length;
        while (end > 0 && char.IsWhiteSpace(part[end - 1]))
        {
            var backslashes = 0;
            while (end - 2 - backslashes >= 0 && part[end - 2 - backslashes] == '\\')
            {
                backslashes++;
            }

            if (backslashes % 2 == 1)
            {
                break;
            }

            end--;
        }

        return part[..end];
    }

    /// <summary>
    /// The DN in one canonical form, for comparisons (case aside, which callers ignore): attribute types in lower case (and
    /// named rather than written as an OID), the spaces LDAP ignores (around RDNs, "=" and "+", and unescaped ones at either
    /// end of a value) removed, every escape decoded (<c>\2C</c> and <c>\,</c> are both a comma) and written again the one
    /// way RFC 4514 does, and the parts of a multi-valued RDN in order. So <c>CN=svc\2Cship</c> and <c>cn = svc\,ship</c>
    /// come out the same.
    /// </summary>
    public static string Normalize(string distinguishedName) =>
        string.Join(',', Split(distinguishedName).Select(rdn =>
            string.Join('+', SplitUnescaped(rdn, '+').Select(CanonicalValue).Order(StringComparer.OrdinalIgnoreCase))));

    public static bool AreEqual(string? left, string? right) =>
        left is not null && right is not null && string.Equals(Normalize(left), Normalize(right), StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether <paramref name="distinguishedName"/> is <paramref name="container"/> or anywhere below it.</summary>
    public static bool IsWithin(string distinguishedName, string container)
    {
        var entry = Split(Normalize(distinguishedName));
        var parent = Split(Normalize(container));
        if (parent.Count == 0 || parent.Count > entry.Count || parent.Any(rdn => rdn.Length == 0))
        {
            return false;
        }

        var offset = entry.Count - parent.Count;
        return !parent.Where((rdn, i) => !string.Equals(entry[offset + i], rdn, StringComparison.OrdinalIgnoreCase)).Any();
    }

    private static List<string> SplitUnescaped(string text, char separator)
    {
        var parts = new List<string>();
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\')
            {
                i++;
            }
            else if (text[i] == separator)
            {
                parts.Add(text[start..i]);
                start = i + 1;
            }
        }

        parts.Add(text[start..]);
        return parts;
    }

    private static string CanonicalValue(string attributeValue)
    {
        var equals = attributeValue.IndexOf('=', StringComparison.Ordinal);
        if (equals < 0)
        {
            return attributeValue.Trim();
        }

        var type = attributeValue[..equals].Trim();
        if (type.StartsWith("oid.", StringComparison.OrdinalIgnoreCase))
        {
            type = type[4..];
        }

        type = TypeNames.TryGetValue(type, out var name) ? name : type.ToLowerInvariant();
        var raw = attributeValue[(equals + 1)..].TrimStart(' ');
        if (raw.StartsWith('#'))
        {
            // The value's BER encoding in hex: compared as written.
            return $"{type}={raw.TrimEnd(' ').ToLowerInvariant()}";
        }

        return Decode(raw) is { } value ? $"{type}={Escape(value)}" : $"{type}={raw.Trim()}";
    }

    // The value with its escapes decoded and the unescaped spaces at its end removed; null when the escapes aren't valid
    // UTF-8 (then it's compared as written).
    private static string? Decode(string raw)
    {
        var bytes = new List<byte>(raw.Length);
        var keep = 0;
        Span<byte> buffer = stackalloc byte[4];
        for (var i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '\\' && i + 2 < raw.Length && IsHex(raw[i + 1]) && IsHex(raw[i + 2]))
            {
                bytes.Add(byte.Parse(raw.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                i += 2;
                keep = bytes.Count;
                continue;
            }

            var escaped = raw[i] == '\\' && i + 1 < raw.Length;
            if (escaped)
            {
                i++;
            }

            var count = char.IsSurrogatePair(raw, i) ? 2 : 1;
            var length = Encoding.UTF8.GetBytes(raw.AsSpan(i, count), buffer);
            i += count - 1;
            bytes.AddRange(buffer[..length]);
            if (escaped || raw[i] != ' ')
            {
                keep = bytes.Count;
            }
        }

        try
        {
            return StrictUtf8.GetString([.. bytes.Take(keep)]);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    private static bool IsHex(char c) => char.IsAsciiHexDigit(c);

    private static string Escape(string value)
    {
        var text = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is '"' or '+' or ',' or ';' or '<' or '>' or '\\' or '=' || (i == 0 && c is '#' or ' ') || (i == value.Length - 1 && c == ' '))
            {
                text.Append('\\').Append(c);
            }
            else if (char.IsControl(c))
            {
                foreach (var b in Encoding.UTF8.GetBytes(c.ToString()))
                {
                    text.Append('\\').Append(b.ToString("x2", CultureInfo.InvariantCulture));
                }
            }
            else
            {
                text.Append(c);
            }
        }

        return text.ToString();
    }
}