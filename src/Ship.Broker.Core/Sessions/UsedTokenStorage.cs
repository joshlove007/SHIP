namespace Ship.Broker.Core.Sessions;

/// <summary>
/// Where the broker keeps which single-use tokens were used (Forgot password's reset tokens and registration's email proofs,
/// see <see cref="UsedTokenList"/>), and how those files are protected. On a DC: the data folder, DPAPI for the machine,
/// SYSTEM and Administrators only. In direct LDAP mode: the portal's key folder. Hosts register one before the broker core;
/// without it (<see cref="InMemory"/>) the lists live in memory, so those tokens can't outlive a restart.
/// </summary>
/// <param name="Folder">The folder the lists are kept in, which must exist; null keeps them in memory.</param>
public sealed record UsedTokenStorage(string? Folder)
{
    public static UsedTokenStorage InMemory { get; } = new(Folder: null);

    /// <summary>Encrypts a list before it's written; by default written as it is.</summary>
    public Func<byte[], byte[]> Protect { get; init; } = static plain => (byte[])plain.Clone();

    /// <summary>Decrypts what was read; throws <see cref="System.Security.Cryptography.CryptographicException"/> when it can't.</summary>
    public Func<byte[], byte[]> Unprotect { get; init; } = static stored => (byte[])stored.Clone();

    /// <summary>Creates a new, empty file (never an existing one) with its final permissions; null for the folder's own.</summary>
    public Func<string, Stream>? CreateFile { get; init; }

    /// <summary>Runs on a list once it's in place (for example to apply its permissions again).</summary>
    public Action<string>? Secure { get; init; }
}
