using System.Security.Cryptography;
using System.Text;
using Ship.Broker.Core.Mail;

namespace Ship.Broker.Linux.Storage;

/// <summary>
/// Seals small secrets (the SMTP password, push tokens, security answers, push destinations) before they're written, with
/// AES-256-GCM under a key made from <c>master.key</c> in the data folder, one derived key per purpose so a file can't be
/// swapped for another's. Linux has nothing like DPAPI, so this is honest about what it gives: a file that's copied alone
/// (a leaked backup of one file, a log, a diff) doesn't give its secret away, but anyone who can read the whole data folder
/// can read everything. The folder's permissions (and the volume's) are what keep it to the broker.
/// </summary>
internal sealed class SecretSealer(string masterKeyPath)
{
    private const byte Version = 1;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly RandomKeyFile _master = new(
        masterKeyPath,
        "everything sealed with it (the SMTP password, push tokens, saved security answers and push destinations) becomes unreadable and has to be entered again");

    public static SecretSealer In(BrokerFolder folder) => new(folder.In("master.key"));

    /// <summary>The protection for one purpose, such as <c>SMTP password</c>; it also creates its files with mode 0600.</summary>
    public FileSecretProtection For(string purpose) => new(this, purpose);

    internal byte[] Seal(byte[] plain, string purpose)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipher = new byte[plain.Length];
        var tag = new byte[TagSize];
        using (var aes = new AesGcm(KeyFor(purpose), TagSize))
        {
            aes.Encrypt(nonce, plain, cipher, tag, Associated(purpose));
        }

        var sealedBytes = new byte[1 + NonceSize + TagSize + cipher.Length];
        sealedBytes[0] = Version;
        nonce.CopyTo(sealedBytes, 1);
        tag.CopyTo(sealedBytes, 1 + NonceSize);
        cipher.CopyTo(sealedBytes, 1 + NonceSize + TagSize);
        return sealedBytes;
    }

    /// <exception cref="CryptographicException">The content isn't something this broker sealed for this purpose.</exception>
    internal byte[] Open(byte[] sealedBytes, string purpose)
    {
        if (sealedBytes.Length < 1 + NonceSize + TagSize || sealedBytes[0] != Version)
        {
            throw new CryptographicException("The file isn't in the format this broker writes.");
        }

        var plain = new byte[sealedBytes.Length - (1 + NonceSize + TagSize)];
        using var aes = new AesGcm(KeyFor(purpose), TagSize);
        aes.Decrypt(
            sealedBytes.AsSpan(1, NonceSize),
            sealedBytes.AsSpan(1 + NonceSize + TagSize),
            sealedBytes.AsSpan(1 + NonceSize, TagSize),
            plain,
            Associated(purpose));
        return plain;
    }

    private byte[] KeyFor(string purpose) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, _master.Value.ToArray(), 32, salt: null, info: Encoding.UTF8.GetBytes("SHIP Broker secret v1 " + purpose));

    private static byte[] Associated(string purpose) => Encoding.UTF8.GetBytes(purpose);
}

/// <summary>A purpose's view of <see cref="SecretSealer"/>, in the shapes the broker core asks for.</summary>
internal sealed class FileSecretProtection(SecretSealer sealer, string purpose) : IMailPasswordProtection
{
    public byte[] Protect(byte[] plain) => sealer.Seal(plain, purpose);

    public byte[] Unprotect(byte[] protectedData) => sealer.Open(protectedData, purpose);

    public Stream Create(string path) => PrivateFiles.Create(path);

    public void Secure(string path) => PrivateFiles.Secure(path);
}
