using System.Globalization;
using System.Text;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// Writes audit events as RFC 5424 syslog messages: <c>&lt;PRI&gt;1 TIMESTAMP HOSTNAME ship-broker PROCID EVENTID [ship@32473
/// eventId=... outcome=... actor=...] BOM message</c>. Structured data holds only the event's fixed fields (event ID, level,
/// outcome, operation, actor, actor SID, targets and client address), escaped as section 6.3.3 says; never anything else the
/// event was logged with.
/// </summary>
public static class SyslogFormatter
{
    public const string AppName = "ship-broker";

    /// <summary>The structured data ID: SHIP's own, under the private enterprise number RFC 5612 sets aside for examples.</summary>
    public const string StructuredDataId = "ship@32473";

    /// <summary>The largest message sent (rsyslog's default limit): more targets or a long message are cut to fit.</summary>
    public const int MaxMessageBytes = 8192;

    private const int MaxHeaderField = 255;
    private const int RoomKeptForMessage = 256;
    private static readonly byte[] Bom = [0xEF, 0xBB, 0xBF];

    /// <summary>The message as bytes, at most <paramref name="maxBytes"/> long.</summary>
    public static byte[] Format(AuditEvent audit, SyslogFacility facility, string? hostName, int processId, int maxBytes = MaxMessageBytes)
    {
        ArgumentNullException.ThrowIfNull(audit);
        var priority = ((int)facility * 8) + Severity(audit.Severity);
        var header = string.Create(CultureInfo.InvariantCulture,
            $"<{priority}>1 {audit.Timestamp.UtcDateTime:yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'} {HeaderField(hostName)} {AppName} {processId} {audit.EventId} ");
        var message = Encoding.UTF8.GetBytes(Clean(audit.Message));
        var targets = audit.Targets ?? [];
        var keep = targets.Count;
        byte[] head;
        while (true)
        {
            head = Encoding.UTF8.GetBytes(header + StructuredData(audit, targets.Take(keep).ToList(), targets.Count - keep) + " ");
            if (keep == 0 || head.Length + Bom.Length + Math.Min(message.Length, RoomKeptForMessage) <= maxBytes)
            {
                break;
            }

            keep /= 2;
        }

        var room = Math.Max(0, maxBytes - head.Length - Bom.Length);
        var length = Utf8Prefix(message, room);
        var result = new byte[head.Length + Bom.Length + length];
        head.CopyTo(result, 0);
        Bom.CopyTo(result, head.Length);
        message.AsSpan(0, length).CopyTo(result.AsSpan(head.Length + Bom.Length));
        return result;
    }

    /// <summary>A message framed for TCP and TLS (RFC 6587 octet counting, as RFC 5425 requires): its length, a space, the message.</summary>
    public static byte[] OctetCounted(byte[] message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var prefix = Encoding.ASCII.GetBytes(message.Length.ToString(CultureInfo.InvariantCulture) + " ");
        return [.. prefix, .. message];
    }

    /// <summary>An SD-PARAM value as section 6.3.3 asks: '"', '\' and ']' escaped with a backslash; control characters become spaces.</summary>
    public static string EscapeParamValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length + 8);
        foreach (var c in value)
        {
            if (c is '"' or '\\' or ']')
            {
                builder.Append('\\').Append(c);
            }
            else
            {
                builder.Append(char.IsControl(c) ? ' ' : c);
            }
        }

        return builder.ToString();
    }

    // RFC 5424 section 6.2.1: emergency 0 ... debug 7.
    private static int Severity(AuditSeverity severity) => severity switch
    {
        AuditSeverity.Critical => 2,
        AuditSeverity.Error => 3,
        AuditSeverity.Warning => 4,
        _ => 6,
    };

    private static string StructuredData(AuditEvent audit, List<string> targets, int omitted)
    {
        var builder = new StringBuilder("[").Append(StructuredDataId);
        Param(builder, "eventId", audit.EventId.ToString(CultureInfo.InvariantCulture));
        Param(builder, "level", audit.Severity.ToString());
        Param(builder, "outcome", audit.EffectiveOutcome);
        Param(builder, "operation", audit.Operation);
        Param(builder, "actor", audit.Actor);
        Param(builder, "actorSid", audit.ActorSid);
        Param(builder, "targets", targets.Count > 0 ? string.Join(", ", targets) : null);
        Param(builder, "targetsOmitted", omitted > 0 ? omitted.ToString(CultureInfo.InvariantCulture) : null);
        Param(builder, "client", audit.ClientAddress);
        return builder.Append(']').ToString();
    }

    private static void Param(StringBuilder builder, string name, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            builder.Append(' ').Append(name).Append("=\"").Append(EscapeParamValue(value)).Append('"');
        }
    }

    // HOSTNAME is 1 to 255 printable US-ASCII characters, or "-".
    private static string HeaderField(string? value)
    {
        var text = new string([.. (value ?? string.Empty).Where(c => c is > ' ' and < (char)127).Take(MaxHeaderField)]);
        return text.Length == 0 ? "-" : text;
    }

    // One line: line breaks and other control characters become spaces.
    private static string Clean(string message) => new([.. message.Select(c => char.IsControl(c) ? ' ' : c)]);

    // The longest prefix of at most max bytes that doesn't cut a character in half.
    private static int Utf8Prefix(byte[] bytes, int max)
    {
        if (bytes.Length <= max)
        {
            return bytes.Length;
        }

        var length = max;
        while (length > 0 && (bytes[length] & 0xC0) == 0x80)
        {
            length--;
        }

        return length;
    }
}
