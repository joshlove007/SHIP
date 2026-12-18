using System.Globalization;

namespace Ship.Core.Directory;

/// <summary>One named bit of a flag attribute such as userAccountControl, or one named value of an enumeration such as sAMAccountType.</summary>
public sealed record DirectoryFlag(long Value, string Name, string Label);

/// <summary>
/// The named bits of Active Directory's flag attributes, shared by the broker (which describes values) and the portal (which
/// shows them as checkboxes in the attribute editor).
/// </summary>
public static class DirectoryFlags
{
    public static IReadOnlyList<DirectoryFlag> UserAccountControl { get; } =
    [
        new(0x1, "SCRIPT", "Logon script runs"),
        new(0x2, "ACCOUNTDISABLE", "Account is disabled"),
        new(0x8, "HOMEDIR_REQUIRED", "Home folder required"),
        new(0x10, "LOCKOUT", "Locked out"),
        new(0x20, "PASSWD_NOTREQD", "Password not required"),
        new(0x40, "PASSWD_CANT_CHANGE", "User can't change password"),
        new(0x80, "ENCRYPTED_TEXT_PWD_ALLOWED", "Store password using reversible encryption"),
        new(0x100, "TEMP_DUPLICATE_ACCOUNT", "Local account in another domain"),
        new(0x200, "NORMAL_ACCOUNT", "Normal account"),
        new(0x800, "INTERDOMAIN_TRUST_ACCOUNT", "Trust account for another domain"),
        new(0x1000, "WORKSTATION_TRUST_ACCOUNT", "Computer account (workstation or member server)"),
        new(0x2000, "SERVER_TRUST_ACCOUNT", "Domain controller account"),
        new(0x10000, "DONT_EXPIRE_PASSWORD", "Password never expires"),
        new(0x20000, "MNS_LOGON_ACCOUNT", "MNS logon account"),
        new(0x40000, "SMARTCARD_REQUIRED", "Smart card required for sign-in"),
        new(0x80000, "TRUSTED_FOR_DELEGATION", "Trusted for delegation (unconstrained)"),
        new(0x100000, "NOT_DELEGATED", "Account is sensitive and can't be delegated"),
        new(0x200000, "USE_DES_KEY_ONLY", "Use only DES encryption"),
        new(0x400000, "DONT_REQ_PREAUTH", "Kerberos pre-authentication not required"),
        new(0x800000, "PASSWORD_EXPIRED", "Password has expired"),
        new(0x1000000, "TRUSTED_TO_AUTH_FOR_DELEGATION", "Trusted to authenticate for delegation"),
        new(0x4000000, "PARTIAL_SECRETS_ACCOUNT", "Read-only domain controller account"),
    ];

    public static IReadOnlyList<DirectoryFlag> UserAccountControlComputed { get; } =
    [
        new(0x10, "LOCKOUT", "Locked out"),
        new(0x800000, "PASSWORD_EXPIRED", "Password has expired"),
        new(0x4000000, "PARTIAL_SECRETS_ACCOUNT", "Read-only domain controller account"),
        new(0x8000000, "USE_AES_KEYS", "Uses AES keys"),
    ];

    public static IReadOnlyList<DirectoryFlag> GroupType { get; } =
    [
        new(0x1, "BUILTIN_LOCAL_GROUP", "Created by the system"),
        new(0x2, "ACCOUNT_GROUP", "Global scope"),
        new(0x4, "RESOURCE_GROUP", "Domain local scope"),
        new(0x8, "UNIVERSAL_GROUP", "Universal scope"),
        new(0x10, "APP_BASIC_GROUP", "Application basic group"),
        new(0x20, "APP_QUERY_GROUP", "Application query group"),
        new(0x80000000, "SECURITY_ENABLED", "Security group"),
    ];

    public static IReadOnlyList<DirectoryFlag> SupportedEncryptionTypes { get; } =
    [
        new(0x1, "DES_CBC_CRC", "DES-CBC-CRC"),
        new(0x2, "DES_CBC_MD5", "DES-CBC-MD5"),
        new(0x4, "RC4_HMAC", "RC4-HMAC"),
        new(0x8, "AES128_CTS_HMAC_SHA1_96", "AES128"),
        new(0x10, "AES256_CTS_HMAC_SHA1_96", "AES256"),
        new(0x20, "AES256_CTS_HMAC_SHA1_96_SK", "AES256 session keys"),
        new(0x10000, "FAST_SUPPORTED", "Kerberos armoring (FAST) supported"),
        new(0x20000, "COMPOUND_IDENTITY_SUPPORTED", "Compound identity supported"),
        new(0x40000, "CLAIMS_SUPPORTED", "Claims supported"),
        new(0x80000, "RESOURCE_SID_COMPRESSION_DISABLED", "Resource SID compression disabled"),
    ];

    /// <summary>sAMAccountType holds exactly one of these values.</summary>
    public static IReadOnlyList<DirectoryFlag> SamAccountType { get; } =
    [
        new(0x0, "SAM_DOMAIN_OBJECT", "Domain"),
        new(0x10000000, "SAM_GROUP_OBJECT", "Security group (global or universal)"),
        new(0x10000001, "SAM_NON_SECURITY_GROUP_OBJECT", "Distribution group (global or universal)"),
        new(0x20000000, "SAM_ALIAS_OBJECT", "Security group (domain local)"),
        new(0x20000001, "SAM_NON_SECURITY_ALIAS_OBJECT", "Distribution group (domain local)"),
        new(0x30000000, "SAM_USER_OBJECT", "User"),
        new(0x30000001, "SAM_MACHINE_ACCOUNT", "Computer"),
        new(0x30000002, "SAM_TRUST_ACCOUNT", "Trust"),
        new(0x40000000, "SAM_APP_BASIC_GROUP", "Application basic group"),
        new(0x40000001, "SAM_APP_QUERY_GROUP", "Application query group"),
    ];

    /// <summary>The flag table for an attribute, or null when it isn't a flag attribute SHIP knows.</summary>
    public static IReadOnlyList<DirectoryFlag>? For(string? attribute) => attribute?.ToUpperInvariant() switch
    {
        "USERACCOUNTCONTROL" => UserAccountControl,
        "MSDS-USER-ACCOUNT-CONTROL-COMPUTED" => UserAccountControlComputed,
        "GROUPTYPE" => GroupType,
        "MSDS-SUPPORTEDENCRYPTIONTYPES" => SupportedEncryptionTypes,
        "SAMACCOUNTTYPE" => SamAccountType,
        _ => null,
    };

    /// <summary>Whether the attribute holds one named value rather than a combination of bits.</summary>
    public static bool IsEnumeration(string? attribute) => string.Equals(attribute, "sAMAccountType", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The names of the bits set in <paramref name="value"/> (or the one matching value, for an enumeration), plus any bits
    /// SHIP doesn't know as hex. Negative values (groupType is stored signed) are read as unsigned 32-bit.
    /// </summary>
    public static IReadOnlyList<string> Describe(string attribute, long value)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        if (For(attribute) is not { } flags)
        {
            return [];
        }

        var bits = Unsigned(value);
        if (IsEnumeration(attribute))
        {
            return [flags.FirstOrDefault(flag => flag.Value == bits)?.Name ?? Hex(bits)];
        }

        var names = new List<string>();
        var known = 0L;
        foreach (var flag in flags)
        {
            known |= flag.Value;
            if ((bits & flag.Value) != 0)
            {
                names.Add(flag.Name);
            }
        }

        if ((bits & ~known) is var unknown and not 0)
        {
            names.Add(Hex(unknown));
        }

        return names;
    }

    /// <summary>
    /// The value to store after turning the bits in <paramref name="flags"/> on or off in <paramref name="current"/>. Bits
    /// SHIP doesn't know are kept, and a value with the top bit of 32 set (groupType's security bit) is written as the
    /// negative 32-bit number Active Directory stores.
    /// </summary>
    public static long Combine(long current, IEnumerable<(long Value, bool On)> flags)
    {
        ArgumentNullException.ThrowIfNull(flags);
        var bits = Unsigned(current);
        foreach (var (flag, on) in flags)
        {
            bits = on ? bits | flag : bits & ~flag;
        }

        return bits is > int.MaxValue and <= uint.MaxValue ? unchecked((int)(uint)bits) : bits;
    }

    private static long Unsigned(long value) => value is < 0 and >= int.MinValue ? value & 0xFFFFFFFF : value;

    private static string Hex(long value) => "0x" + value.ToString("X", CultureInfo.InvariantCulture);
}
