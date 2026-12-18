namespace Ship.Broker.Core.Admin;

/// <summary>
/// The one directory call LAPS and BitLocker need beyond <see cref="IAdminObjectDirectory"/>, which reads and writes their
/// attributes as the admin: decrypting an encrypted Windows LAPS password. It runs on the domain controller as the admin
/// (S4U), so Windows only decrypts it for someone the LAPS policy authorized.
/// </summary>
public interface IAdminSecretsDirectory
{
    /// <summary>
    /// Decrypts the DPAPI-NG blob of an msLAPS-EncryptedPassword value (without its 16-byte header) as the admin. The caller
    /// clears <see cref="LapsDecryption.Plaintext"/> when it's done with it.
    /// </summary>
    Task<LapsDecryption> DecryptLapsPasswordAsync(DirectoryAccount admin, byte[] protectedBlob, CancellationToken cancellationToken);
}

public enum LapsDecryptOutcome
{
    Done,

    /// <summary>Windows refused (the admin isn't an authorized decryptor, or the key couldn't be reached); logged by the directory.</summary>
    Refused,

    /// <summary>This directory connection can't decrypt LAPS passwords.</summary>
    Unsupported,
}

/// <summary>The decrypted LAPS value (UTF-16 JSON, as Windows LAPS writes it) when <see cref="Outcome"/> is Done.</summary>
public sealed record LapsDecryption(LapsDecryptOutcome Outcome, byte[]? Plaintext = null)
{
    public override string ToString() => $"{nameof(LapsDecryption)} {{ Outcome = {Outcome} }}";
}
