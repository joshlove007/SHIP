using System.Text.Json.Serialization;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>What SHIP remembers about one kid.</summary>
public sealed class FamilyKidState
{
    /// <summary>The kid's SID when this was written, so a reused objectGUID can't be mistaken for them.</summary>
    public string Sid { get; set; } = string.Empty;

    public FamilyHoursMode Mode { get; set; }

    public List<string> Schedules { get; set; } = [];

    /// <summary>For <see cref="FamilyHoursMode.Custom"/>: the hours the admin chose (UTC hex); null for any time.</summary>
    public string? Custom { get; set; }

    public bool Bedtime { get; set; }

    /// <summary>Whether <see cref="Written"/> holds what SHIP last wrote to logonHours.</summary>
    public bool HasWritten { get; set; }

    /// <summary>logonHours as SHIP last wrote it (normalized hex), null for any time; only meaningful with <see cref="HasWritten"/>.</summary>
    public string? Written { get; set; }

    /// <summary>Who the scheduler writes the hours as when the week changes them: whoever last applied them (never an extension's grantor).</summary>
    public FamilyActor? Actor { get; set; }

    /// <summary>When the extension was granted: the hours it adds are the ones from here to <see cref="ExtensionUntil"/>.</summary>
    public DateTimeOffset? ExtensionFrom { get; set; }

    public DateTimeOffset? ExtensionUntil { get; set; }

    /// <summary>Who granted the extension: the scheduler takes it back as them. Kept after it ended until that's done.</summary>
    public FamilyActor? ExtendedBy { get; set; }

    public DateTimeOffset? PausedAt { get; set; }

    public FamilyActor? PausedBy { get; set; }

    /// <summary>The account is disabled because the bedtime switch disabled it (and only then).</summary>
    public bool AtBedtime { get; set; }

    /// <summary>
    /// Bedtime was about to disable the account (saved first) and hasn't saved that it did. Found on a later check, it means
    /// the broker stopped in between: SHIP can't tell its disable from someone else's, so it never enables the account.
    /// </summary>
    public bool BedtimePending { get; set; }

    /// <summary>The hours were changed outside SHIP: the scheduler leaves them alone until an admin applies them again.</summary>
    public bool HoursStopped { get; set; }

    /// <summary>Something SHIP couldn't do on its own, for the admin.</summary>
    public string? Problem { get; set; }

    /// <summary>A background change that failed isn't tried again before this.</summary>
    public DateTimeOffset? RetryAfter { get; set; }

    [JsonIgnore]
    public bool Paused => PausedAt is not null;

    /// <summary>Whether SHIP has anything left to do or show for this kid.</summary>
    [JsonIgnore]
    public bool IsEmpty => Mode == FamilyHoursMode.NotManaged && !Bedtime && ExtensionUntil is null && !Paused && !AtBedtime && !BedtimePending && Problem is null;
}
