using System.Text.RegularExpressions;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// A user named by its objectGUID or SID, the only ways the portal may name a target. Distinguished names from the portal
/// are never accepted, so it can't point the broker at an object it didn't get from an earlier result.
/// </summary>
public sealed partial record AdminTarget
{
    private AdminTarget(Guid? objectGuid, string? sid)
    {
        ObjectGuid = objectGuid;
        Sid = sid;
    }

    public Guid? ObjectGuid { get; }

    public string? Sid { get; }

    public static AdminTarget FromGuid(Guid objectGuid) => new(objectGuid, null);

    public static AdminTarget? Parse(string? value)
    {
        value = value?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > 80)
        {
            return null;
        }

        if (Guid.TryParseExact(value, "D", out var guid) && guid != Guid.Empty)
        {
            return new AdminTarget(guid, null);
        }

        // Users always have a domain SID: S-1-5-21-<three domain parts>-<RID>.
        return DomainSid().IsMatch(value) ? new AdminTarget(null, value.ToUpperInvariant()) : null;
    }

    public override string ToString() => ObjectGuid?.ToString("D") ?? Sid!;

    [GeneratedRegex(@"\A[sS]-1-5-21(-[0-9]{1,10}){4}\z", RegexOptions.CultureInvariant)]
    private static partial Regex DomainSid();
}
