namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// A user's authenticator, read from where it's stored: the secret (kept in memory only while it's needed), when it was
/// set up, and its recovery codes as hashes. <see cref="Format"/> says which format it was stored in.
/// </summary>
/// <param name="PwmHash">For PWM's format: how PWM hashed the recovery codes (null for SHIP's format).</param>
/// <param name="PwmIdentifier">For PWM's format: the label PWM stored, kept when the record is written back.</param>
public sealed record AuthenticatorRecord(
    byte[] Secret,
    DateTimeOffset? CreatedAt,
    IReadOnlyList<StoredRecoveryCode> RecoveryCodes,
    OtpFormat Format,
    PwmRecoveryHash? PwmHash = null,
    string? PwmIdentifier = null)
{
    public int RecoveryCodesLeft => RecoveryCodes.Count(code => !code.Used);

    /// <summary>Overwrites the secret in memory once it's no longer needed.</summary>
    public void Wipe() => System.Security.Cryptography.CryptographicOperations.ZeroMemory(Secret);

    // The secret must never reach a log line.
    public override string ToString() => $"{nameof(AuthenticatorRecord)} {{ Format = {Format}, CreatedAt = {CreatedAt:O}, RecoveryCodesLeft = {RecoveryCodesLeft} }}";
}
