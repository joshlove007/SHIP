using System.Buffers.Binary;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Ship.Ldap.Directory;

/// <summary>
/// Security identifiers as text and bytes, without Windows APIs (the portal runs on Linux). OpenLDAP entries have no SID,
/// so SHIP gives each one a stable stand-in made from its entryUUID: <c>S-1-5-21-a-b-c-d</c>, where a, b and c are the
/// UUID's first three 32-bit parts and d is the fourth plus 2^32. That fits where Ship.Broker.Core expects a domain SID,
/// maps back to exactly one entryUUID, and its last part can never be a well-known RID such as 500 or 512.
/// </summary>
internal static partial class SidText
{
    private const ulong StandInOffset = 1UL << 32;

    /// <summary>The SID in <c>S-1-...</c> form, or null when the bytes aren't one.</summary>
    public static string? FromBytes(ReadOnlySpan<byte> sid)
    {
        if (sid.Length < 8 || sid[0] != 1)
        {
            return null;
        }

        var count = sid[1];
        if (count > 15 || sid.Length != 8 + (4 * count))
        {
            return null;
        }

        ulong authority = 0;
        for (var i = 2; i < 8; i++)
        {
            authority = (authority << 8) | sid[i];
        }

        var text = new System.Text.StringBuilder("S-1-").Append(authority.ToString(CultureInfo.InvariantCulture));
        for (var i = 0; i < count; i++)
        {
            text.Append('-').Append(BinaryPrimitives.ReadUInt32LittleEndian(sid[(8 + (4 * i))..]).ToString(CultureInfo.InvariantCulture));
        }

        return text.ToString();
    }

    /// <summary>The binary form of a SID, or null when <paramref name="sid"/> isn't one.</summary>
    public static byte[]? ToBytes(string? sid)
    {
        if (sid is null || !SidPattern().IsMatch(sid))
        {
            return null;
        }

        var parts = sid.Split('-');
        if (!ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var authority) || authority >= 1UL << 48)
        {
            return null;
        }

        var subAuthorities = parts[3..];
        var bytes = new byte[8 + (4 * subAuthorities.Length)];
        bytes[0] = 1;
        bytes[1] = (byte)subAuthorities.Length;
        for (var i = 7; i >= 2; i--)
        {
            bytes[i] = (byte)(authority & 0xFF);
            authority >>= 8;
        }

        for (var i = 0; i < subAuthorities.Length; i++)
        {
            if (!uint.TryParse(subAuthorities[i], NumberStyles.None, CultureInfo.InvariantCulture, out var value))
            {
                return null;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8 + (4 * i)), value);
        }

        return bytes;
    }

    /// <summary>The stand-in SID for an OpenLDAP entry with this entryUUID.</summary>
    public static string StandInFor(Guid entryUuid)
    {
        Span<byte> bytes = stackalloc byte[16];
        entryUuid.TryWriteBytes(bytes, bigEndian: true, out _);
        var a = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        var b = BinaryPrimitives.ReadUInt32BigEndian(bytes[4..]);
        var c = BinaryPrimitives.ReadUInt32BigEndian(bytes[8..]);
        var d = BinaryPrimitives.ReadUInt32BigEndian(bytes[12..]) + StandInOffset;
        return string.Create(CultureInfo.InvariantCulture, $"S-1-5-21-{a}-{b}-{c}-{d}");
    }

    /// <summary>The entryUUID a stand-in SID was made from, or null when <paramref name="sid"/> isn't a stand-in.</summary>
    public static Guid? EntryUuidOf(string? sid)
    {
        var match = sid is null ? Match.Empty : StandInPattern().Match(sid);
        if (!match.Success ||
            !uint.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var a) ||
            !uint.TryParse(match.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var b) ||
            !uint.TryParse(match.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var c) ||
            !ulong.TryParse(match.Groups[4].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var d) ||
            d < StandInOffset || d - StandInOffset > uint.MaxValue)
        {
            return null;
        }

        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, a);
        BinaryPrimitives.WriteUInt32BigEndian(bytes[4..], b);
        BinaryPrimitives.WriteUInt32BigEndian(bytes[8..], c);
        BinaryPrimitives.WriteUInt32BigEndian(bytes[12..], (uint)(d - StandInOffset));
        return new Guid(bytes, bigEndian: true);
    }

    [GeneratedRegex(@"\A[sS]-1-[0-9]{1,15}(-[0-9]{1,10}){1,15}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SidPattern();

    [GeneratedRegex(@"\A[sS]-1-5-21-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10})-([0-9]{10})\z", RegexOptions.CultureInvariant)]
    private static partial Regex StandInPattern();
}
