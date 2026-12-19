using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>One scheduled run's report, as kept.</summary>
public sealed record CleanupReport(AdminCleanupRunSummary Summary, string Rules, IReadOnlyList<AdminCleanupEntry> Entries);

/// <summary>When an account's owner was warned that a scheduled run will disable or move it.</summary>
/// <param name="LastSignIn">The account's last sign-in when it was warned (null: never). A newer one means its owner signed in since.</param>
/// <param name="LastSignInKept">
/// Whether <paramref name="LastSignIn"/> was recorded: warnings saved before SHIP kept it don't count, so their owners are warned again.
/// </param>
public sealed record CleanupWarning(DateTimeOffset At, Guid Id, DateTimeOffset? LastSignIn = null, bool LastSignInKept = false)
{
    /// <summary>
    /// Whether this warning still counts for the account <paramref name="id"/>, last signed in at <paramref name="lastSignIn"/>:
    /// it's for that account, not older than <see cref="CleanupState.KeepWarningsFor"/>, and nobody signed in since it was sent.
    /// </summary>
    public bool Holds(Guid id, DateTimeOffset? lastSignIn, DateTimeOffset now) =>
        Id == id && LastSignInKept && now <= At + CleanupState.KeepWarningsFor && (lastSignIn is not { } signedIn || (LastSignIn is { } seen && signedIn <= seen));
}

/// <summary>
/// What scheduled cleanup runs remember: the local date of the last scheduled run (so a restart doesn't run twice), who was
/// warned and when (by SID), and the latest <see cref="MaxReports"/> reports, newest first. Read strictly: anything unexpected
/// makes it unreadable, and runs stop rather than warn everyone again or forget who was warned.
/// </summary>
public sealed class CleanupState
{
    public const int MaxReports = 12;

    /// <summary>The most accounts one report lists.</summary>
    public const int MaxEntries = 1000;

    /// <summary>A warning older than this is dropped (and the account is warned again before anything happens).</summary>
    public static readonly TimeSpan KeepWarningsFor = TimeSpan.FromDays(180);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) },
    };

    public string? LastRun { get; set; }

    public Dictionary<string, CleanupWarning> Warned { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public List<CleanupReport> Reports { get; set; } = [];

    [JsonIgnore]
    public DateOnly? LastRunDate =>
        DateOnly.TryParseExact(LastRun, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null;

    public void Add(CleanupReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        Reports.Insert(0, report);
        if (Reports.Count > MaxReports)
        {
            Reports.RemoveRange(MaxReports, Reports.Count - MaxReports);
        }
    }

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    /// <exception cref="FormatException">The text isn't state SHIP wrote.</exception>
    public static CleanupState Parse(string? text)
    {
        if (text is null)
        {
            return new CleanupState();
        }

        CleanupState? state;
        try
        {
            state = JsonSerializer.Deserialize<CleanupState>(text, Json);
        }
        catch (JsonException ex)
        {
            throw new FormatException($"It isn't cleanup state SHIP wrote: {ex.Message}", ex);
        }

        if (state?.Warned is null || state.Reports is null || (state.LastRun is not null && state.LastRunDate is null) ||
            state.Warned.Any(pair => !pair.Key.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) || pair.Value is null) ||
            state.Reports.Any(report => report?.Summary is null || report.Rules is null || report.Entries is null || report.Entries.Any(entry => entry?.Name is null || entry.Location is null)))
        {
            throw new FormatException("It isn't cleanup state SHIP wrote: an entry is missing.");
        }

        var warned = new Dictionary<string, CleanupWarning>(StringComparer.OrdinalIgnoreCase);
        foreach (var (sid, warning) in state.Warned)
        {
            if (!warned.TryAdd(sid, warning))
            {
                throw new FormatException("It isn't cleanup state SHIP wrote: an account is in it twice.");
            }
        }

        state.Warned = warned;
        return state;
    }
}
