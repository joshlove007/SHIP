using System.Text.RegularExpressions;

namespace Ship.Portal.History;

/// <summary>
/// An event's text as the Activity table shows it: without the exception type names, object IDs and internal code names the
/// event log carries for troubleshooting. The untouched text stays one hover away, and in the CSV download.
/// </summary>
internal static partial class ActivityText
{
    private const string Id = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";

    public static string Plain(string message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var text = ExceptionName().Replace(message, "(");
        text = BracketedId().Replace(text, string.Empty);
        text = ReportId().Replace(text, string.Empty);
        text = NoticeKind().Replace(text, match => match.Groups[1].Value + Words(match.Groups[2].Value));
        text = StorageNote().Replace(text, string.Empty);
        return RunKind().Replace(text, match =>
            $"{match.Groups[1].Value} ({(match.Groups[2].Value == "Schedule" ? "scheduled" : "run from Settings")}{(match.Groups[3].Success ? ", " + Words(match.Groups[3].Value) : null)})");
    }

    // "NewSignIn" → "new sign in".
    private static string Words(string name) => WordStart().Replace(name, " ").ToLowerInvariant();

    [GeneratedRegex(@"\((?:\w+\.)*\w+Exception: ")]
    private static partial Regex ExceptionName();

    [GeneratedRegex($@" ?\({Id}\)")]
    private static partial Regex BracketedId();

    [GeneratedRegex($@" Report {Id}\.")]
    private static partial Regex ReportId();

    [GeneratedRegex(@"((?:was sent a security notice: )|(?:[Ss]ecurity notice \())([A-Z][A-Za-z]+)")]
    private static partial Regex NoticeKind();

    [GeneratedRegex(@"(cleanup|reminders) \((Schedule|Settings)(?:, (ReportOnly|Disable|Move))?\)")]
    private static partial Regex RunKind();

    [GeneratedRegex(@" \(stored in \w+, \w+ format\)")]
    private static partial Regex StorageNote();

    [GeneratedRegex("(?<=[a-z])(?=[A-Z])")]
    private static partial Regex WordStart();
}
