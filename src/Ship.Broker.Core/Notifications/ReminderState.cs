using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Which password expiry reminders went out: per account (by SID), the password they were about (when it was set) and the
/// smallest number of days a reminder was sent for, and which addresses got it. A new password starts over. It also remembers the day of the last
/// scheduled run, so a restart doesn't send the day's reminders twice. Read strictly: anything unexpected makes it unreadable.
/// </summary>
public sealed class ReminderState
{
    /// <summary>Entries are dropped this long after their reminder: by then that password has expired or been changed.</summary>
    public static readonly TimeSpan KeepFor = TimeSpan.FromDays(NotificationsPolicy.MaxReminderDays + 10);

    private const int AddressKeyBytes = 8;
    private const int MaxAddresses = 8;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = false,
    };

    /// <summary>The local date (yyyy-MM-dd) of the last scheduled run.</summary>
    public string? LastRun { get; set; }

    /// <summary>Required when read: a file without it isn't state SHIP wrote, rather than "nothing sent yet".</summary>
    [JsonRequired]
    public Dictionary<string, ReminderRecord> Sent { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The last scheduled run's date, if there was one.</summary>
    [JsonIgnore]
    public DateOnly? LastRunDate =>
        DateOnly.TryParseExact(LastRun, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null;

    /// <summary>Whether a reminder for <paramref name="days"/> (or fewer) days went out for this password, to at least one address.</summary>
    public bool WasSent(string sid, DateTimeOffset passwordLastSet, int days) =>
        Sent.TryGetValue(sid, out var record) && record.PasswordLastSet == passwordLastSet && record.Days <= days;

    /// <summary>Which of <paramref name="addresses"/> still need the reminder for <paramref name="days"/> days for this password.</summary>
    public IReadOnlyList<string> Missing(string sid, DateTimeOffset passwordLastSet, int days, IReadOnlyList<string> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        if (!WasSent(sid, passwordLastSet, days))
        {
            return addresses;
        }

        // One for fewer days already went out, or a record from before addresses were tracked: nothing is missing.
        var record = Sent[sid];
        return record.Days < days || record.To is not { } to ? [] : [.. addresses.Where(address => !to.Contains(AddressKey(address), StringComparer.Ordinal))];
    }

    /// <summary>Records that <paramref name="address"/> got the reminder for <paramref name="days"/> days for this password.</summary>
    public void Record(string sid, DateTimeOffset passwordLastSet, int days, string address, DateTimeOffset sentAt)
    {
        var key = AddressKey(address);
        // The most recent few are kept, so many address changes can't make a record its own reader refuses.
        Sent[sid] = Sent.TryGetValue(sid, out var record) && record.PasswordLastSet == passwordLastSet && record.Days == days && record.To is { } to
            ? record with { SentAt = sentAt, To = [.. to.Where(existing => existing != key).Append(key).TakeLast(MaxAddresses)] }
            : new ReminderRecord(passwordLastSet, days, sentAt, [key]);
    }

    /// <summary>How an address is kept on record: a short hash, so the file isn't a list of addresses.</summary>
    public static string AddressKey(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(address.Trim().ToUpperInvariant())), 0, AddressKeyBytes);
    }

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
                pair.Value.Days is < 1 or > NotificationsPolicy.MaxReminderDays ||
                (pair.Value.To is { } to && (to.Count is 0 or > MaxAddresses || to.Any(key => !IsAddressKey(key))))))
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

    private static bool IsAddressKey(string? key) =>
        key is { Length: AddressKeyBytes * 2 } && key.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
}
