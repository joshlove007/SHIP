using Ship.Broker.Core.Admin;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Family;

/// <summary>A kid's account as the broker read it.</summary>
/// <param name="Parents">The parent links as read (extended DNs parsed); <see cref="ParentsTruncated"/> when there were more than SHIP reads.</param>
public sealed record FamilyKidEntry(
    AdminEntry Entry,
    Guid Id,
    string Sid,
    string SamAccountName,
    string DisplayName,
    int? UserAccountControl,
    IReadOnlyList<AdminObjectLink> Parents,
    bool ParentsTruncated)
{
    /// <summary>Disabled, or a userAccountControl that can't be read (which counts as disabled).</summary>
    public bool Disabled => UserAccountControl is not { } flags || (flags & 0x2) != 0;

    /// <summary>logonHours as hex (capitals), null when every hour is allowed (not set, or all set).</summary>
    public string? LogonHours => Entry.Bytes("logonHours") is { Length: AccountRestrictions.LogonHoursBytes } raw
        ? AccountRestrictions.NormalizeLogonHours(Convert.ToHexString(raw))
        : null;

    /// <summary>logonHours has a value SHIP can't read as 21 bytes.</summary>
    public bool LogonHoursUnreadable => Entry.Bytes("logonHours") is { } raw && raw.Length != AccountRestrictions.LogonHoursBytes;

    /// <summary>How the event log names the account: "emma (guid)".</summary>
    public string Label => $"{SamAccountName} ({Id:D})";
}
