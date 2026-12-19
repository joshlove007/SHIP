using System.Buffers.Binary;
using System.Globalization;
using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>SIDs as text and as bytes, without Windows' own SecurityIdentifier (so this works and is tested on any platform).</summary>
public static class SecurityIdentifiers
{
    public const string Everyone = "S-1-1-0";
    public const string CreatorOwner = "S-1-3-0";
    public const string OwnerRights = "S-1-3-4";
    public const string AnonymousLogon = "S-1-5-7";
    public const string EnterpriseDomainControllers = "S-1-5-9";
    public const string PrincipalSelf = "S-1-5-10";
    public const string AuthenticatedUsers = "S-1-5-11";
    public const string LocalSystem = "S-1-5-18";
    public const string Administrators = "S-1-5-32-544";
    public const string Users = "S-1-5-32-545";
    public const string Guests = "S-1-5-32-546";

    /// <summary>Names of SIDs that aren't objects in the domain (or whose objects live in CN=Builtin), as ADUC shows them.</summary>
    public static IReadOnlyDictionary<string, string> WellKnown { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        [Everyone] = "Everyone",
        [CreatorOwner] = "CREATOR OWNER",
        ["S-1-3-1"] = "CREATOR GROUP",
        [OwnerRights] = "OWNER RIGHTS",
        ["S-1-5-1"] = "DIALUP",
        ["S-1-5-2"] = "NETWORK",
        ["S-1-5-3"] = "BATCH",
        ["S-1-5-4"] = "INTERACTIVE",
        ["S-1-5-6"] = "SERVICE",
        [AnonymousLogon] = "ANONYMOUS LOGON",
        [EnterpriseDomainControllers] = "ENTERPRISE DOMAIN CONTROLLERS",
        [PrincipalSelf] = "SELF",
        [AuthenticatedUsers] = "Authenticated Users",
        ["S-1-5-14"] = "Remote Interactive Logon",
        ["S-1-5-15"] = "This Organization",
        [LocalSystem] = "SYSTEM",
        ["S-1-5-19"] = "LOCAL SERVICE",
        ["S-1-5-20"] = "NETWORK SERVICE",
        [Administrators] = "Administrators",
        [Users] = "Users",
        [Guests] = "Guests",
        ["S-1-5-32-547"] = "Power Users",
        ["S-1-5-32-548"] = "Account Operators",
        ["S-1-5-32-549"] = "Server Operators",
        ["S-1-5-32-550"] = "Print Operators",
        ["S-1-5-32-551"] = "Backup Operators",
        ["S-1-5-32-552"] = "Replicator",
        ["S-1-5-32-554"] = "Pre-Windows 2000 Compatible Access",
        ["S-1-5-32-555"] = "Remote Desktop Users",
        ["S-1-5-32-556"] = "Network Configuration Operators",
        ["S-1-5-32-557"] = "Incoming Forest Trust Builders",
        ["S-1-5-32-558"] = "Performance Monitor Users",
        ["S-1-5-32-559"] = "Performance Log Users",
        ["S-1-5-32-560"] = "Windows Authorization Access Group",
        ["S-1-5-32-561"] = "Terminal Server License Servers",
        ["S-1-5-32-562"] = "Distributed COM Users",
        ["S-1-5-32-568"] = "IIS_IUSRS",
        ["S-1-5-32-569"] = "Cryptographic Operators",
        ["S-1-5-32-573"] = "Event Log Readers",
        ["S-1-5-32-574"] = "Certificate Service DCOM Access",
        ["S-1-5-32-575"] = "RDS Remote Access Servers",
        ["S-1-5-32-576"] = "RDS Endpoint Servers",
        ["S-1-5-32-577"] = "RDS Management Servers",
        ["S-1-5-32-578"] = "Hyper-V Administrators",
        ["S-1-5-32-579"] = "Access Control Assistance Operators",
        ["S-1-5-32-580"] = "Remote Management Users",
        ["S-1-5-32-582"] = "Storage Replica Administrators",
    };

    /// <summary>
    /// Accounts that are the system or administrators by design: SYSTEM, Administrators, the domain controllers and the
    /// operator groups, and in any domain of the forest the Administrator account, Domain Admins, Domain Controllers, Schema
    /// Admins and Enterprise Admins. Rights for them aren't flagged as risky, and SHIP never removes their entries.
    /// </summary>
    public static bool IsPrivileged(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        return sid.ToUpperInvariant() switch
        {
            LocalSystem or Administrators or EnterpriseDomainControllers or "S-1-5-32-548" or "S-1-5-32-549" or "S-1-5-32-550" or "S-1-5-32-551" => true,
            var text when text.StartsWith("S-1-5-21-", StringComparison.Ordinal) => Rid(text) is 500 or 512 or 516 or 518 or 519,
            _ => false,
        };
    }

    /// <summary>
    /// Entries for these are part of how Windows and Active Directory work (CREATOR OWNER, SELF, OWNER RIGHTS, ENTERPRISE
    /// DOMAIN CONTROLLERS, the read-only, enterprise read-only and cloneable domain controllers' groups, Pre-Windows 2000
    /// Compatible Access, Windows Authorization Access Group, Terminal Server License Servers, Key Admins, Enterprise Key
    /// Admins, Cert Publishers, RAS and IAS Servers), on top of <see cref="IsPrivileged"/> accounts. SHIP never removes them.
    /// </summary>
    public static bool IsSystemTrustee(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        return IsPrivileged(sid) || sid.ToUpperInvariant() switch
        {
            CreatorOwner or "S-1-3-1" or OwnerRights or PrincipalSelf or "S-1-5-32-554" or "S-1-5-32-560" or "S-1-5-32-561" => true,
            var text when text.StartsWith("S-1-5-21-", StringComparison.Ordinal) => Rid(text) is 498 or 517 or 521 or 522 or 526 or 527 or 553,
            _ => false,
        };
    }

    /// <summary>Groups that hold (nearly) every account: granting them something grants it to everyone in the domain.</summary>
    public static bool IsBroad(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        return sid.ToUpperInvariant() switch
        {
            Everyone or AuthenticatedUsers or Users or "S-1-5-32-554" or "S-1-5-15" or "S-1-5-2" or "S-1-5-4" => true,
            var text when text.StartsWith("S-1-5-21-", StringComparison.Ordinal) => Rid(text) is 513 or 515,
            _ => false,
        };
    }

    /// <summary>
    /// Anonymous and guest accounts and groups, krbtgt, and the domain controllers' groups (read-only and cloneable ones
    /// too): SHIP never grants them anything.
    /// </summary>
    public static bool IsNeverGranted(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        return sid.ToUpperInvariant() switch
        {
            AnonymousLogon or Guests or EnterpriseDomainControllers => true,
            var text when text.StartsWith("S-1-5-21-", StringComparison.Ordinal) => Rid(text) is 498 or 501 or 502 or 514 or 516 or 521 or 522,
            _ => false,
        };
    }

    /// <summary>The last part of a SID, or null when it has none.</summary>
    public static long? Rid(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        var dash = sid.LastIndexOf('-');
        return dash > 0 && long.TryParse(sid.AsSpan(dash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var rid) ? rid : null;
    }

    /// <summary>A binary SID as text, or null when the bytes aren't one.</summary>
    public static string? Text(byte[]? bytes) => AdminObjectText.SidText(bytes);

    /// <summary>A SID's binary form, or null when the text isn't a SID (S-1-authority-subauthorities, at most 15 of them).</summary>
    public static byte[]? ToBytes(string? sid)
    {
        if (sid is null || !sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var parts = sid[4..].Split('-');
        if (parts.Length is < 1 or > 16 || !ulong.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var authority) || authority > 0xFFFFFFFFFFFF)
        {
            return null;
        }

        var bytes = new byte[8 + (4 * (parts.Length - 1))];
        bytes[0] = 1;
        bytes[1] = (byte)(parts.Length - 1);
        for (var i = 0; i < 6; i++)
        {
            bytes[7 - i] = (byte)(authority >> (8 * i));
        }

        for (var i = 1; i < parts.Length; i++)
        {
            if (!uint.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out var sub))
            {
                return null;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8 + (4 * (i - 1))), sub);
        }

        return bytes;
    }

    /// <summary>The SID in its usual form (upper case S, no leading zeros), or null when it isn't one.</summary>
    public static string? Canonical(string? sid) => ToBytes(sid) is { } bytes ? Text(bytes) : null;
}
