namespace Ship.Broker.Core.Admin;

/// <summary>
/// Groups that hold (nearly) everyone or every machine, which can never be SHIP's admin group: told by their well-known SID
/// or domain RID, never by name (names are translated and can be reused).
/// </summary>
public static class BroadGroups
{
    public const string Refusal =
        "This group takes in everyone (or every computer) in the domain, so it can't be SHIP's admin group. Choose a group of admins, such as Domain Admins or a group you create for SHIP.";

    private static readonly HashSet<string> WellKnown = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-1-0", // Everyone
        "S-1-2-0", // Local
        "S-1-2-1", // Console logon
        "S-1-5-1", // Dialup
        "S-1-5-2", // Network
        "S-1-5-3", // Batch
        "S-1-5-4", // Interactive
        "S-1-5-6", // Service
        "S-1-5-7", // Anonymous logon
        "S-1-5-9", // Enterprise Domain Controllers
        "S-1-5-11", // Authenticated Users
        "S-1-5-13", // Terminal server users
        "S-1-5-14", // Remote interactive logon
        "S-1-5-15", // This organization
        "S-1-5-113", // Local account
        "S-1-5-32-545", // BUILTIN\Users
        "S-1-5-32-546", // BUILTIN\Guests
        "S-1-5-32-554", // BUILTIN\Pre-Windows 2000 Compatible Access
        "S-1-5-32-555", // BUILTIN\Remote Desktop Users
        "S-1-5-32-559", // BUILTIN\Performance Log Users
        "S-1-5-32-558", // BUILTIN\Performance Monitor Users
    };

    // Domain Users, Domain Guests, Domain Computers, Domain Controllers, Read-only Domain Controllers, Enterprise
    // Read-only Domain Controllers, Cloneable Domain Controllers.
    private static readonly HashSet<string> DomainRids = ["513", "514", "515", "516", "521", "498", "522"];

    /// <summary>Whether <paramref name="sid"/> is such a group: a well-known one, or a domain group with one of those RIDs.</summary>
    public static bool IsBroad(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        var value = sid.Trim();
        if (WellKnown.Contains(value))
        {
            return true;
        }

        // S-1-5-21-<three sub-authorities>-<RID>: a domain's own groups.
        var parts = value.Split('-');
        return parts.Length == 8 && parts[0] == "S" && parts[1] == "1" && parts[2] == "5" && parts[3] == "21" && DomainRids.Contains(parts[7]);
    }
}