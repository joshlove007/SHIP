using System.Globalization;
using System.Text;
using Ship.Channel;
using Ship.Portal.Queries;

namespace Ship.Portal.History;

/// <summary>SHIP's activity as CSV, quoted and formula-safe the same way as query results (<see cref="QueryCsv.Escape"/>).</summary>
internal static class ActivityCsv
{
    public static string Write(AdminActivityPage page)
    {
        ArgumentNullException.ThrowIfNull(page);
        var text = new StringBuilder();
        Line(text, ["Time (UTC)", "Event ID", "Part of SHIP", "Outcome", "Who", "Who (SID)", "Operation", "Objects", "What happened"]);
        foreach (var item in page.Events)
        {
            Line(text,
            [
                item.Time.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                item.EventId.ToString(CultureInfo.InvariantCulture),
                AdminActivityFeatures.Find(item.Feature)?.Label,
                Outcome(item.Outcome),
                item.Actor,
                item.ActorSid,
                item.Operation,
                string.Join(" ", item.Objects),
                item.Message,
            ]);
        }

        return text.ToString();
    }

    public static string Outcome(AdminActivityOutcome outcome) => outcome switch
    {
        AdminActivityOutcome.Succeeded => "Succeeded",
        AdminActivityOutcome.Refused => "Refused or warned",
        _ => "Failed",
    };

    private static void Line(StringBuilder text, IEnumerable<string?> cells) => text.AppendJoin(',', cells.Select(QueryCsv.Escape)).Append("\r\n");
}
