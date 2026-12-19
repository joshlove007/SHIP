using System.Text.Json;
using System.Text.Json.Serialization;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Family;

/// <summary>
/// What family accounts remember, by the kid's objectGUID: the schedules or hours applied, extensions, pauses and bedtime.
/// Kept in <c>family.json</c> in the broker's data folder. Read strictly: anything unexpected makes it unreadable, and the
/// scheduler stops rather than forget whose hours to put back.
/// </summary>
public sealed class FamilyState
{
    /// <summary>The most kids SHIP remembers.</summary>
    public const int MaxKids = 500;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) },
    };

    public Dictionary<Guid, FamilyKidState> Kids { get; set; } = [];

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    /// <summary>The kid's state, added when there's none yet.</summary>
    public FamilyKidState For(Guid id, string sid)
    {
        if (!Kids.TryGetValue(id, out var kid) || !string.Equals(kid.Sid, sid, StringComparison.OrdinalIgnoreCase))
        {
            Kids[id] = kid = new FamilyKidState { Sid = sid };
        }

        return kid;
    }

    /// <summary>Forgets kids with nothing left to remember.</summary>
    public void Prune()
    {
        foreach (var id in Kids.Where(pair => pair.Value.IsEmpty).Select(pair => pair.Key).ToList())
        {
            Kids.Remove(id);
        }
    }

    /// <exception cref="FormatException">The text isn't state SHIP wrote.</exception>
    public static FamilyState Parse(string? text)
    {
        if (text is null)
        {
            return new FamilyState();
        }

        FamilyState? state;
        try
        {
            state = JsonSerializer.Deserialize<FamilyState>(text, Json);
        }
        catch (JsonException ex)
        {
            throw new FormatException($"It isn't family state SHIP wrote: {ex.Message}", ex);
        }

        if (state?.Kids is null || state.Kids.Count > MaxKids || state.Kids.Any(pair => pair.Key == Guid.Empty || !Valid(pair.Value)))
        {
            throw new FormatException("It isn't family state SHIP wrote: an entry is missing or doesn't fit.");
        }

        return state;
    }

    private static bool Valid(FamilyKidState? kid) =>
        kid is { Sid: { } sid, Schedules: { } schedules } && sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && Enum.IsDefined(kid.Mode) &&
        schedules.All(name => name is { Length: > 0 and <= 64 }) &&
        (kid.Custom is null || AccountRestrictions.IsLogonHours(kid.Custom)) && (kid.Written is null || AccountRestrictions.IsLogonHours(kid.Written)) &&
        Valid(kid.Actor) && Valid(kid.ExtendedBy) && Valid(kid.PausedBy) && (kid.ExtensionUntil is null || kid.ExtendedBy is not null) &&
        (kid.PausedAt is null || kid.PausedBy is not null);

    private static bool Valid(FamilyActor? actor) =>
        actor is null || (actor.Sid?.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) == true && actor.Name is { Length: > 0 and <= 256 });
}
