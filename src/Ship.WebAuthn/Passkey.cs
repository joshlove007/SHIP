namespace Ship.WebAuthn;

/// <summary>What attestation showed about where a passkey's private key is kept.</summary>
public enum PasskeyAttestation
{
    /// <summary>Not asked for, or none given.</summary>
    None,

    /// <summary>Given, but it doesn't chain to a trusted root.</summary>
    Unverified,

    /// <summary>Verified: the key is kept in software.</summary>
    Software,

    /// <summary>Verified: the key is bound to hardware.</summary>
    Hardware,
}

/// <summary>One stored passkey. Only the public key is kept; the private key never leaves the person's device.</summary>
/// <param name="Id">The credential ID, base64url.</param>
/// <param name="PublicKey">The COSE public key.</param>
/// <param name="SignCount">The authenticator's counter as last seen; 0 when it keeps none.</param>
/// <param name="BackupEligible">The key can be synced to other devices (WebAuthn's BE flag).</param>
/// <param name="BackedUp">The key is synced or backed up now (BS flag).</param>
/// <param name="SiteId">The site it was made for; it only works there.</param>
public sealed record Passkey(
    string Id,
    byte[] PublicKey,
    uint SignCount,
    bool BackupEligible,
    bool BackedUp,
    PasskeyAttestation Attestation,
    Guid AaGuid,
    IReadOnlyList<string> Transports,
    string Name,
    string SiteId,
    DateTimeOffset CreatedAt,
    DateTimeOffset? LastUsedAt = null)
{
    /// <summary>
    /// The RFC 8176 value for a sign-in with this passkey: <c>hwk</c> only when verified attestation showed a hardware key
    /// that can't be synced, <c>swk</c> for everything else.
    /// </summary>
    public string Amr => Attestation == PasskeyAttestation.Hardware && !BackupEligible ? "hwk" : "swk";

    /// <summary>Whether it was added from a session that had proven a second factor.</summary>
    public bool AddedWithSecondFactor { get; init; }

    /// <summary>The <c>amr</c> values of the session that added it.</summary>
    public IReadOnlyList<string> AddedAmr { get; init; } = [];

    public override string ToString() => $"{nameof(Passkey)} {{ Name = {Name}, SiteId = {SiteId}, CreatedAt = {CreatedAt:O} }}";
}
