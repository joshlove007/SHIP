using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// What the attribute editor never reads, never writes, and only writes after a recent sign-in, and how values are shown.
/// These rules come on top of Active Directory's own permissions, never instead of them.
/// </summary>
public static class AdminAttributeRules
{
    /// <summary>Secrets and password material. Never requested from the directory, so their values never reach the broker's memory.</summary>
    public static IReadOnlySet<string> NeverRead { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "unicodePwd", "userPassword", "supplementalCredentials", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "priorValue", "currentValue",
        "trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing", "pekList", "msDS-ExecuteScriptPassword",
        "msDS-ManagedPassword", "ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
        "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory", "msFVE-RecoveryPassword", "msFVE-KeyPackage",
        "msTPM-OwnerInformation", "msTPM-OwnerInformationTemp", "msKds-RootKeyData", "msPKIDPAPIMasterKeys", "msPKIAccountCredentials", "msPKIRoamingTimeStamp",
        "pwmResponseSet", "pwmOtpSecret", "unixUserPassword", "msSFU30Password", "userPKCS12", "msPKI-CredentialRoamingTokens",
    };

    /// <summary>Attributes that identify the object or are kept by Active Directory itself. Shown, never edited here.</summary>
    public static IReadOnlySet<string> NeverWrite { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "objectClass", "objectCategory", "nTSecurityDescriptor", "objectGUID", "objectSid", "distinguishedName", "name", "cn", "ou", "dc",
        "instanceType", "isDeleted", "isRecycled", "isCriticalSystemObject", "systemFlags", "whenCreated", "whenChanged", "uSNCreated",
        "uSNChanged", "sAMAccountType", "lastKnownParent", "objectVersion", "replPropertyMetaData", "msDS-KrbTgtLink",
    };

    /// <summary>
    /// Attributes that change how an account authenticates or what it may do on others' behalf: delegation, service principal
    /// names, account flags, SID history and key credentials, plus the recovery email and mobile number, which say where the
    /// owner is reached. Changing them needs a recent sign-in, like a password reset.
    /// </summary>
    public static IReadOnlySet<string> NeedRecentSignIn { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "servicePrincipalName", "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "userAccountControl",
        "sIDHistory", "adminCount", "msDS-KeyCredentialLink", "altSecurityIdentities", "primaryGroupID", "msDS-SupportedEncryptionTypes",
        "msDS-AdditionalDnsHostName", "dNSHostName", "scriptPath",
        ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile,
    };

    /// <summary>The names an account signs in with: changing them in All attributes needs a recent sign-in, as Rename does.</summary>
    public static IReadOnlySet<string> SignInNames { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "sAMAccountName", "userPrincipalName" };

    /// <summary>Constructed attributes worth showing. Others are listed but not read, since some are expensive or need arguments.</summary>
    public static IReadOnlySet<string> ConstructedToRead { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "canonicalName", "createTimeStamp", "modifyTimeStamp", "msDS-User-Account-Control-Computed", "msDS-UserPasswordExpiryTimeComputed",
        "msDS-PrincipalName", "primaryGroupToken", "structuralObjectClass", "msDS-ResultantPSO", "msDS-KeyVersionNumber",
        "msDS-Approx-Immed-Subordinates", "msDS-parentdistname",
    };

    private static readonly HashSet<string> FileTimes = new(StringComparer.OrdinalIgnoreCase)
    {
        "accountExpires", "badPasswordTime", "lastLogoff", "lastLogon", "lastLogonTimestamp", "lockoutTime", "pwdLastSet", "creationTime",
        "msDS-LastSuccessfulInteractiveLogonTime", "msDS-LastFailedInteractiveLogonTime", "msDS-UserPasswordExpiryTimeComputed",
        "msLAPS-PasswordExpirationTime", "ms-Mcs-AdmPwdExpirationTime", "msDS-LogonTimeSyncInterval",
    };

    private static readonly HashSet<string> Intervals = new(StringComparer.OrdinalIgnoreCase)
    {
        "maxPwdAge", "minPwdAge", "lockoutDuration", "lockOutObservationWindow", "forceLogoff", "msDS-MaximumPasswordAge",
        "msDS-MinimumPasswordAge", "msDS-LockoutDuration", "msDS-LockoutObservationWindow",
    };

    /// <summary>The syntax of an attribute from its attributeSyntax and oMSyntax.</summary>
    public static AdminAttributeSyntax SyntaxOf(AttributeDefinition attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        return attribute.Syntax switch
        {
            "2.5.5.1" => AdminAttributeSyntax.DistinguishedName,
            "2.5.5.2" => AdminAttributeSyntax.ObjectIdentifier,
            "2.5.5.3" or "2.5.5.4" or "2.5.5.5" or "2.5.5.6" or "2.5.5.12" => AdminAttributeSyntax.Text,
            "2.5.5.7" => AdminAttributeSyntax.DnWithBinary,
            "2.5.5.8" => AdminAttributeSyntax.Boolean,
            "2.5.5.9" => AdminAttributeSyntax.Number,
            "2.5.5.10" => AdminAttributeSyntax.OctetString,
            "2.5.5.11" => attribute.OmSyntax == 23 ? AdminAttributeSyntax.UtcTime : AdminAttributeSyntax.GeneralizedTime,
            "2.5.5.14" => AdminAttributeSyntax.DnWithString,
            "2.5.5.15" => AdminAttributeSyntax.SecurityDescriptor,
            "2.5.5.16" => AdminAttributeSyntax.LargeNumber,
            "2.5.5.17" => AdminAttributeSyntax.Sid,
            _ => AdminAttributeSyntax.Other,
        };
    }

    public static AdminAttributeFormat FormatOf(string name, AdminAttributeSyntax syntax) => syntax switch
    {
        AdminAttributeSyntax.Sid => AdminAttributeFormat.Sid,
        AdminAttributeSyntax.LargeNumber when FileTimes.Contains(name) => AdminAttributeFormat.FileTime,
        AdminAttributeSyntax.LargeNumber when Intervals.Contains(name) => AdminAttributeFormat.Interval,
        AdminAttributeSyntax.Number or AdminAttributeSyntax.LargeNumber when DirectoryFlags.For(name) is not null => AdminAttributeFormat.Flags,
        AdminAttributeSyntax.OctetString when name.EndsWith("GUID", StringComparison.OrdinalIgnoreCase) => AdminAttributeFormat.UniqueId,
        _ => AdminAttributeFormat.None,
    };

    /// <summary>Syntaxes the editor can write. Binary values, SIDs, permissions and DN-with-data values are only shown.</summary>
    public static bool IsEditable(AdminAttributeSyntax syntax) => syntax is AdminAttributeSyntax.Text or AdminAttributeSyntax.Number
        or AdminAttributeSyntax.LargeNumber or AdminAttributeSyntax.Boolean or AdminAttributeSyntax.GeneralizedTime or AdminAttributeSyntax.UtcTime
        or AdminAttributeSyntax.DistinguishedName or AdminAttributeSyntax.ObjectIdentifier;

    /// <summary>Whether SHIP reads the attribute's values at all.</summary>
    public static bool IsReadable(AttributeDefinition attribute, IReadOnlySet<string> neverRead)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        ArgumentNullException.ThrowIfNull(neverRead);
        return !neverRead.Contains(attribute.Name) &&
               SyntaxOf(attribute) != AdminAttributeSyntax.SecurityDescriptor &&
               (!attribute.IsConstructed || ConstructedToRead.Contains(attribute.Name));
    }
}
