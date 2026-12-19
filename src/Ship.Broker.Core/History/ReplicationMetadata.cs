using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;

namespace Ship.Broker.Core.History;

/// <summary>
/// Reads Active Directory's replication metadata: msDS-ReplAttributeMetaData and msDS-ReplValueMetaData, whose values are
/// small XML documents (<c>&lt;DS_REPL_ATTR_META_DATA&gt;&lt;pszAttributeName&gt;...</c>). Anything else (a DTD, a second root,
/// a repeated or nested field, a missing name, an unreadable number or time) makes the value unreadable rather than guessed at.
/// </summary>
public static partial class ReplicationMetadata
{
    public const string AttributeMetadataName = "msDS-ReplAttributeMetaData";
    public const string ValueMetadataName = "msDS-ReplValueMetaData";

    /// <summary>One value is a few hundred bytes; anything far larger isn't what Active Directory writes.</summary>
    private const int MaxValueCharacters = 16 * 1024;

    // FILETIME 0, which the metadata writes for "never" (for example ftimeDeleted of a value that's there).
    private static readonly DateTimeOffset Never = new(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>One msDS-ReplAttributeMetaData value, or null when it isn't in the format Active Directory writes.</summary>
    public static AttributeMetadata? ParseAttribute(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (Read(raw, "DS_REPL_ATTR_META_DATA") is not { } fields || Name(fields) is not { } name || Version(fields) is not { } version ||
            !TryTime(fields, "ftimeLastOriginatingChange", out var changed) || !TryGuid(fields, out var invocation))
        {
            return null;
        }

        return new AttributeMetadata(name, version, changed, invocation, Text(fields, "pszLastOriginatingDsaDN"));
    }

    /// <summary>One msDS-ReplValueMetaData value, or null when it isn't in the format Active Directory writes.</summary>
    public static ValueMetadata? ParseValue(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (Read(raw, "DS_REPL_VALUE_META_DATA") is not { } fields || Name(fields) is not { } name || Version(fields) is not { } version ||
            Text(fields, "pszObjectDn") is not { } value ||
            !TryTime(fields, "ftimeCreated", out var created) || !TryTime(fields, "ftimeDeleted", out var deleted) ||
            !TryTime(fields, "ftimeLastOriginatingChange", out var changed) || !TryGuid(fields, out var invocation))
        {
            return null;
        }

        return new ValueMetadata(name, value, version, created, deleted, changed, invocation, Text(fields, "pszLastOriginatingDsaDN"));
    }

    /// <summary>
    /// The domain controller's name from its NTDS Settings DN (<c>CN=NTDS Settings,CN=DC01,CN=Servers,CN=Site,CN=Sites,...</c>
    /// gives DC01), marked as removed when Active Directory has deleted it since. Null when the DN isn't one.
    /// </summary>
    public static string? ServerName(string? dsaDistinguishedName)
    {
        if (string.IsNullOrWhiteSpace(dsaDistinguishedName))
        {
            return null;
        }

        var rdns = AdminDirectoryText.SplitRdns(dsaDistinguishedName);
        if (rdns.Count < 4 || !DistinguishedNames.FirstValue(rdns[0]).StartsWith("NTDS Settings", StringComparison.OrdinalIgnoreCase) ||
            !rdns[1].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) || !string.Equals(rdns[2], "CN=Servers", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var (server, removed) = WithoutDeletedMark(DistinguishedNames.FirstValue(rdns[1]));
        removed |= WithoutDeletedMark(DistinguishedNames.FirstValue(rdns[0])).Deleted;
        return server.Length == 0 ? null : removed ? $"{server} (removed)" : server;
    }

    /// <summary>
    /// A deleted object's name without what Active Directory adds to it (<c>Ann\0ADEL:&lt;objectGUID&gt;</c>, a line break
    /// escaped as \0A or written as is), and whether it had that.
    /// </summary>
    public static (string Name, bool Deleted) WithoutDeletedMark(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var mark = DeletedMark().Match(name);
        return mark.Success ? (name[..mark.Index], true) : (name, false);
    }

    private static Dictionary<string, string>? Read(byte[] raw, string root)
    {
        if (raw.Length > MaxValueCharacters * 4)
        {
            return null;
        }

        // Active Directory ends each value with a NUL.
        var text = Encoding.UTF8.GetString(raw).TrimEnd('\0').Trim();
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxValueCharacters,
            MaxCharactersFromEntities = 0,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            IgnoreWhitespace = true,
        };
        try
        {
            using var reader = XmlReader.Create(new StringReader(text), settings);
            if (reader.MoveToContent() != XmlNodeType.Element || reader.LocalName != root || reader.IsEmptyElement)
            {
                return null;
            }

            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            reader.Read();
            while (reader.NodeType != XmlNodeType.EndElement)
            {
                if (reader.NodeType != XmlNodeType.Element)
                {
                    return null;
                }

                var name = reader.LocalName;
                var value = reader.IsEmptyElement ? string.Empty : null;
                if (value is not null)
                {
                    reader.Read();
                }
                else
                {
                    // Throws for a field that holds elements of its own.
                    value = reader.ReadElementContentAsString();
                }

                if (!fields.TryAdd(name, value))
                {
                    return null;
                }
            }

            // Past the root's end: anything but the end of the document (a second root) throws or is refused here.
            reader.Read();
            return reader.EOF ? fields : null;
        }
        catch (XmlException)
        {
            return null;
        }
    }

    private static string? Text(Dictionary<string, string> fields, string name) =>
        fields.TryGetValue(name, out var value) && value.Trim() is { Length: > 0 } text ? text : null;

    private static string? Name(Dictionary<string, string> fields) =>
        Text(fields, "pszAttributeName") is { } name && AttributeName().IsMatch(name) ? name : null;

    private static long? Version(Dictionary<string, string> fields) =>
        long.TryParse(Text(fields, "dwVersion"), NumberStyles.None, CultureInfo.InvariantCulture, out var version) ? version : null;

    // Missing is fine (null); present but unreadable isn't.
    private static bool TryTime(Dictionary<string, string> fields, string name, out DateTimeOffset? time)
    {
        time = null;
        if (Text(fields, name) is not { } text)
        {
            return true;
        }

        if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
        {
            return false;
        }

        time = parsed <= Never ? null : parsed;
        return true;
    }

    private static bool TryGuid(Dictionary<string, string> fields, out Guid? invocation)
    {
        invocation = null;
        if (Text(fields, "uuidLastOriginatingDsaInvocationID") is not { } text)
        {
            return true;
        }

        if (!Guid.TryParse(text, out var guid))
        {
            return false;
        }

        invocation = guid == Guid.Empty ? null : guid;
        return true;
    }

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();

    [GeneratedRegex(@"(\\0A|\n)DEL:", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex DeletedMark();
}
