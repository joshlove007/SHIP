using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Which password expiry reminders went out: per account (by SID), the password they were about (when it was set) and the
/// smallest number of days a reminder was sent for. A new password starts over. It also remembers the day of the last
/// scheduled run, so a restart doesn't send the day's reminders twice. Read strictly: anything unexpected makes it unreadable.
/// </summary>
public sealed class ReminderState
{
    /// <summary>Entries are dropped this long after their reminder: by then that password has expired or been changed.</summary>
    public static readonly TimeSpan KeepFor = TimeSpan.FromDays(NotificationsPolicy.MaxReminderDays + 10);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = false,
    };

    /// <summary>The local date (yyyy-MM-dd) of the last scheduled run.</summary>
    public string? LastRun { get; set; }

    public Dictionary<string, ReminderRecord> Sent { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The last scheduled run's date, if there was one.</summary>
    [JsonIgnore]
    public DateOnly? LastRunDate =>
        DateOnly.TryParseExact(LastRun, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null;

    /// <summary>Whether a reminder for <paramref name="days"/> (or fewer) days already went out for this password.</summary>
    public bool WasSent(string sid, DateTimeOffset passwordLastSet, int days) =>
        Sent.TryGetValue(sid, out var record) && record.PasswordLastSet == passwordLastSet && record.Days <= days;

    public void Record(string sid, DateTimeOffset passwordLastSet, int days, DateTimeOffset sentAt) =>
        Sent[sid] = new ReminderRecord(passwordLastSet, days, sentAt);

    /// <summary>Drops entries older than <see cref="KeepFor"/>.</summary>
    public void Prune(DateTimeOffset now)
    {
        foreach (var (sid, record) in Sent.ToList())
        {
            if (record.SentAt + KeepFor < now)
            {
                Sent.Remove(sid);
            }
        }
    }

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    /// <summary>Reads saved state; null text means nothing was saved yet.</summary>
    /// <exception cref="FormatException">The text isn't state SHIP wrote.</exception>
    public static ReminderState Parse(string? text)
    {
        if (text is null)
        {
            return new ReminderState();
        }

        ReminderState? state;
        try
        {
            state = JsonSerializer.Deserialize<ReminderState>(text, Json);
        }
        catch (JsonException ex)
        {
            throw new FormatException($"It isn't reminder state SHIP wrote: {ex.Message}", ex);
        }

        if (state?.Sent is null || (state.LastRun is not null && state.LastRunDate is null) ||
            state.Sent.Any(pair => !pair.Key.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) || pair.Value is null ||
                pair.Value.Days is < 1 or > NotificationsPolicy.MaxReminderDays))
        {
            throw new FormatException("It isn't reminder state SHIP wrote: an entry is missing or out of range.");
        }

        // The JSON reader compares keys exactly; SIDs are looked up regardless of case, so the same SID twice is malformed too.
        var sent = new Dictionary<string, ReminderRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var (sid, record) in state.Sent)
        {
            if (!sent.TryAdd(sid, record))
            {
                throw new FormatException("It isn't reminder state SHIP wrote: an account is in it twice.");
            }
        }

        state.Sent = sent;
        return state;
    }
}
