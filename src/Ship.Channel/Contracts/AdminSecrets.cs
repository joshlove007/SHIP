namespace Ship.Channel;

/// <summary>
/// Windows LAPS passwords and BitLocker recovery keys on computer pages. Like the rest of the console, every call takes the
/// admin's session and runs as the admin (S4U), so Active Directory's confidential-attribute permissions decide what each
/// admin can read. Secrets are only read by the reveal operations, each one audited, and never by any other operation.
/// </summary>
public static class AdminSecretOperations
{
    /// <summary><see cref="AdminObjectRequest"/> (a computer) → <see cref="AdminLapsStatus"/>: when the LAPS password expires, never the password.</summary>
    public const string Laps = "admin.laps.get";

    /// <summary><see cref="AdminObjectRequest"/> (a computer) → <see cref="AdminLapsPassword"/>. Audited; needs a recent sign-in.</summary>
    public const string RevealLaps = "admin.laps.reveal";

    /// <summary><see cref="AdminObjectRequest"/> (a computer) → <see cref="AdminLapsStatus"/>: the computer sets a new password the next time it checks in. Audited.</summary>
    public const string ExpireLaps = "admin.laps.expire";

    /// <summary><see cref="AdminObjectRequest"/> (a computer) → <see cref="AdminBitLockerKeyList"/>: its recovery keys' IDs and dates, never the keys.</summary>
    public const string BitLockerKeys = "admin.bitlocker.list";

    /// <summary><see cref="AdminBitLockerKeyRequest"/> → <see cref="AdminBitLockerPassword"/>. Audited; needs a recent sign-in.</summary>
    public const string RevealBitLocker = "admin.bitlocker.reveal";

    /// <summary>
    /// <see cref="AdminBitLockerSearchRequest"/> → <see cref="AdminBitLockerKeyList"/>: recovery keys anywhere in the domain by
    /// the first 8 characters of their key ID, like ADUC's BitLocker Recovery Password Viewer.
    /// </summary>
    public const string FindBitLocker = "admin.bitlocker.find";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values for LAPS and BitLocker. The console's own (not found, recent sign-in, ...) come from <see cref="AdminErrorCodes"/>.</summary>
public static class AdminSecretErrorCodes
{
    /// <summary>The broker policy turns off showing LAPS passwords or BitLocker recovery keys.</summary>
    public const string RevealDisabled = "admin_reveal_disabled";

    /// <summary>Nothing is stored, or Active Directory doesn't let the admin read it (both look the same to LDAP).</summary>
    public const string NotStored = "admin_secret_not_stored";

    /// <summary>The LAPS password is encrypted and Windows didn't decrypt it for the admin (not an authorized decryptor, or it can't be decrypted here).</summary>
    public const string Encrypted = "admin_laps_encrypted";

    /// <summary>LAPS doesn't manage this computer (no expiry is set), so there's nothing to expire.</summary>
    public const string NotManaged = "admin_laps_not_managed";
}

/// <summary>Whether the admin may ask for a computer's LAPS password or BitLocker recovery keys, as far as SHIP decides it.</summary>
public enum AdminRevealState
{
    /// <summary>SHIP allows it; Active Directory's permissions still decide.</summary>
    Allowed,

    /// <summary>The broker policy turns it off.</summary>
    TurnedOff,

    /// <summary>A domain controller or another object SHIP never acts on.</summary>
    Critical,

    /// <summary>A protected computer (adminCount=1) and the policy turns off actions on protected accounts.</summary>
    Protected,
}

/// <summary>Where a revealed LAPS password came from.</summary>
public enum AdminLapsSource
{
    /// <summary>Windows LAPS, stored in clear text (msLAPS-Password).</summary>
    WindowsLaps,

    /// <summary>Windows LAPS, encrypted (msLAPS-EncryptedPassword), decrypted on the domain controller as the admin.</summary>
    WindowsLapsEncrypted,

    /// <summary>Legacy Microsoft LAPS (ms-Mcs-AdmPwd).</summary>
    Legacy,
}

/// <summary>What SHIP knows about a computer's LAPS password without reading it.</summary>
/// <param name="WindowsLaps">Windows LAPS manages it (msLAPS-PasswordExpirationTime is set).</param>
/// <param name="LegacyLaps">Legacy Microsoft LAPS manages it (ms-Mcs-AdmPwdExpirationTime is set).</param>
/// <param name="CanExpire">SHIP would let the admin expire it (not a critical object, protected computers allowed).</param>
/// <param name="RecentSignInUntil">Until when this session counts as a recent sign-in for showing it.</param>
public sealed record AdminLapsStatus(
    Guid Computer,
    bool WindowsLaps,
    DateTimeOffset? WindowsLapsExpires,
    bool LegacyLaps,
    DateTimeOffset? LegacyLapsExpires,
    AdminRevealState Reveal,
    bool CanExpire,
    DateTimeOffset? RecentSignInUntil);

/// <summary>A computer's LAPS password, as revealed to the admin. Never logged or kept.</summary>
/// <param name="Account">The managed local account, when LAPS records it (Windows LAPS does, legacy LAPS doesn't).</param>
/// <param name="Updated">When LAPS last set it, when LAPS records it.</param>
public sealed record AdminLapsPassword(Guid Computer, AdminLapsSource Source, string? Account, string Password, DateTimeOffset? Updated, DateTimeOffset? Expires)
{
    public override string ToString() => $"{nameof(AdminLapsPassword)} {{ Computer = {Computer}, Source = {Source}, Account = {Account} }}";
}

/// <summary>One BitLocker recovery key stored for a computer (an msFVE-RecoveryInformation object under it).</summary>
/// <param name="Id">The recovery information object's objectGUID, how the portal names it.</param>
/// <param name="KeyId">The key ID (msFVE-RecoveryGuid) BitLocker shows on the recovery screen.</param>
/// <param name="Added">When the key was backed up.</param>
/// <param name="Reveal">Whether SHIP lets the admin ask for this key.</param>
public sealed record AdminBitLockerKey(Guid Id, Guid? KeyId, DateTimeOffset? Added, Guid Computer, string ComputerName, AdminRevealState Reveal);

/// <summary>Recovery keys of one computer, or found by key ID. Never the recovery passwords themselves.</summary>
/// <param name="Truncated">More keys exist than the broker looks at; narrow the search.</param>
/// <param name="RecentSignInUntil">Until when this session counts as a recent sign-in for showing a key.</param>
public sealed record AdminBitLockerKeyList(IReadOnlyList<AdminBitLockerKey> Keys, bool Truncated, DateTimeOffset? RecentSignInUntil);

/// <summary>Payload of <see cref="AdminSecretOperations.RevealBitLocker"/>: the key must be stored under that computer.</summary>
public sealed record AdminBitLockerKeyRequest(SessionRequest Session, string Computer, string Key);

/// <summary>A BitLocker recovery password, as revealed to the admin. Never logged or kept.</summary>
public sealed record AdminBitLockerPassword(Guid Computer, Guid Key, Guid? KeyId, string RecoveryPassword)
{
    public override string ToString() => $"{nameof(AdminBitLockerPassword)} {{ Computer = {Computer}, Key = {Key}, KeyId = {KeyId} }}";
}

/// <summary>Payload of <see cref="AdminSecretOperations.FindBitLocker"/>: the first 8 characters of a key ID, or the whole ID.</summary>
public sealed record AdminBitLockerSearchRequest(SessionRequest Session, string KeyId)
{
    public const int MaxResults = 20;
}
