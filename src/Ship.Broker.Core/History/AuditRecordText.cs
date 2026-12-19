using System.Text.RegularExpressions;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.History;

/// <summary>
/// Reads an event as the broker writes it to the Application log (.NET's event log logger): a header of
/// <c>Category: ...</c>, <c>EventId: ...</c> and one line per scope value (<see cref="AuditScope"/>), a blank line, the message,
/// and possibly the error details. Only the header holds scope values, and only <see cref="AuditScope"/> writes them there,
/// so text in a message can't pose as one.
/// </summary>
public static partial class AuditRecordText
{
    /// <summary>The longest message passed on; the event log keeps the rest.</summary>
    public const int MaxMessageLength = 1000;

    private const string ErrorDetails = " (The broker's event log has the error details.)";

    public static AuditRecordFields Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        text = text.Replace("\r\n", "\n", StringComparison.Ordinal);
        string? category = null, operation = null, actor = null, actorSid = null;
        var targets = new List<string>();
        var message = text;

        // Events not written by the logger (or the later parts of one too long for a single entry) have no header.
        if (text.StartsWith("Category: ", StringComparison.Ordinal))
        {
            var end = text.IndexOf("\n\n", StringComparison.Ordinal);
            var header = end < 0 ? text : text[..end];
            message = end < 0 ? string.Empty : text[(end + 2)..];
            foreach (var line in header.Split('\n'))
            {
                var colon = line.IndexOf(": ", StringComparison.Ordinal);
                if (colon <= 0)
                {
                    continue;
                }

                var value = line[(colon + 2)..].Trim();
                switch (line[..colon])
                {
                    case "Category":
                        category ??= value;
                        break;
                    case AuditScope.OperationKey:
                        operation ??= value;
                        break;
                    case AuditScope.ActorKey:
                        actor ??= value;
                        break;
                    case AuditScope.ActorSidKey:
                        actorSid ??= IsSid(value) ? value : null;
                        break;
                    case AuditScope.TargetsKey when targets.Count == 0:
                        targets.AddRange(value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                            .Where(target => Guid.TryParseExact(target, "D", out _) || IsSid(target)).Take(AuditScope.MaxTargets));
                        break;
                }
            }
        }

        var details = message.IndexOf("\n\nException: ", StringComparison.Ordinal);
        message = (details >= 0 ? message[..details] : message).Trim();
        if (message.Length > MaxMessageLength)
        {
            message = message[..MaxMessageLength] + "…";
        }

        if (details >= 0)
        {
            message += ErrorDetails;
        }

        // Events written before requests carried an actor still name the admin first ("Admin ann: ...").
        if (actor is null && AdminFirst().Match(message) is { Success: true } match)
        {
            actor = match.Groups["name"].Value;
        }

        return new AuditRecordFields(category, operation, actor, actorSid, targets, message);
    }

    private static bool IsSid(string value) => Sid().IsMatch(value);

    [GeneratedRegex(@"\A[sS]-1(-[0-9]{1,10}){1,15}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Sid();

    [GeneratedRegex(@"\AAdmin (?<name>[^\s:,()]{1,104})[\s:]", RegexOptions.CultureInvariant)]
    private static partial Regex AdminFirst();
}
