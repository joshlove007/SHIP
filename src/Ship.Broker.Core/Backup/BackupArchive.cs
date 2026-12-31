using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ship.Broker.Core.Backup;

/// <summary>One file in a backup, by its name relative to the broker's data folder, with <c>/</c> between folders.</summary>
public sealed record BackupEntry(string Name, byte[] Content);

/// <summary>What a backup holds, once opened.</summary>
public sealed record BackupContents(string Platform, string Host, DateTimeOffset Created, IReadOnlyList<BackupEntry> Entries);

/// <summary>
/// The backup file: a zip of the files, encrypted with a fresh AES-256-GCM key that is wrapped with the admin's RSA public
/// key (OAEP, SHA-256). Layout: <c>SHIPBAK1</c>, the wrapped key's length (4 bytes, big endian), the wrapped key, a 12 byte
/// nonce, a 16 byte tag, then the ciphertext; everything before the tag is authenticated with it. The computer that writes
/// backups can't read them. Anyone with the public key can make a file that opens, though, so a backup is only as
/// trustworthy as the place it was kept.
/// </summary>
public static class BackupArchive
{
    public const int MinKeyBits = 3072;

    /// <summary>The largest backup SHIP writes or opens; the files are small (keys, settings, one per user for some features).</summary>
    public const int MaxBytes = 256 * 1024 * 1024;

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const string ManifestName = "backup.json";

    private static ReadOnlySpan<byte> Magic => "SHIPBAK1"u8;

    private sealed record Manifest(string Platform, string Host, DateTimeOffset Created);

    /// <summary>Why <paramref name="pem"/> can't be used as the backup key, or null.</summary>
    public static string? CheckPublicKey(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        if (pem.Contains("PRIVATE", StringComparison.Ordinal))
        {
            return "That's the private key. Keep it offline and paste the public key here.";
        }

        try
        {
            using var key = RSA.Create();
            key.ImportFromPem(pem);
            return key.KeySize < MinKeyBits ? $"Use an RSA key of at least {MinKeyBits} bits." : null;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            return "This isn't an RSA public key in PEM form (it starts with -----BEGIN PUBLIC KEY-----).";
        }
    }

    /// <summary>A short name for a public key, so an admin can tell which private key opens a backup.</summary>
    public static string Fingerprint(string publicKeyPem)
    {
        using var key = RSA.Create();
        key.ImportFromPem(publicKeyPem);
        return Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()))[..16].ToLowerInvariant();
    }

    public static byte[] Write(string publicKeyPem, string platform, string host, DateTimeOffset created, IEnumerable<BackupEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(publicKeyPem);
        ArgumentNullException.ThrowIfNull(entries);
        using var recipient = RSA.Create();
        recipient.ImportFromPem(publicKeyPem);
        if (CheckPublicKey(publicKeyPem) is { } problem)
        {
            throw new CryptographicException(problem);
        }

        using var plain = new MemoryStream();
        using (var zip = new ZipArchive(plain, ZipArchiveMode.Create, leaveOpen: true))
        {
            Add(zip, ManifestName, JsonSerializer.SerializeToUtf8Bytes(new Manifest(platform, host, created)));
            foreach (var entry in entries)
            {
                Add(zip, entry.Name, entry.Content);
                if (plain.Length > MaxBytes)
                {
                    throw new IOException("There is too much to back up.");
                }
            }
        }

        var key = RandomNumberGenerator.GetBytes(32);
        var content = plain.ToArray();
        try
        {
            var wrapped = recipient.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
            var headerLength = Magic.Length + 4 + wrapped.Length + NonceSize;
            var file = new byte[headerLength + TagSize + content.Length];
            Magic.CopyTo(file);
            BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(Magic.Length), wrapped.Length);
            wrapped.CopyTo(file, Magic.Length + 4);
            var nonce = file.AsSpan(headerLength - NonceSize, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, content, file.AsSpan(headerLength + TagSize), file.AsSpan(headerLength, TagSize), file.AsSpan(0, headerLength));
            return file;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(content);
            CryptographicOperations.ZeroMemory(plain.GetBuffer());
        }
    }

    /// <exception cref="CryptographicException">Not a SHIP backup, damaged, or made for another key.</exception>
    public static BackupContents Read(byte[] file, RSA privateKey)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(privateKey);
        const string Damaged = "This isn't a SHIP backup, or it's damaged.";
        if (file.Length < Magic.Length + 4 || file.Length > MaxBytes + 4096 || !file.AsSpan(0, Magic.Length).SequenceEqual(Magic))
        {
            throw new CryptographicException(Damaged);
        }

        var wrappedLength = BinaryPrimitives.ReadInt32BigEndian(file.AsSpan(Magic.Length));
        if (wrappedLength is < 1 or > 2048 || file.Length < Magic.Length + 4 + wrappedLength + NonceSize + TagSize)
        {
            throw new CryptographicException(Damaged);
        }

        var headerLength = Magic.Length + 4 + wrappedLength + NonceSize;
        byte[] key;
        try
        {
            key = privateKey.Decrypt(file.AsSpan(Magic.Length + 4, wrappedLength).ToArray(), RSAEncryptionPadding.OaepSHA256);
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("This private key doesn't open this backup.", ex);
        }

        var content = new byte[file.Length - headerLength - TagSize];
        try
        {
            using (var aes = new AesGcm(key, TagSize))
            {
                aes.Decrypt(file.AsSpan(headerLength - NonceSize, NonceSize), file.AsSpan(headerLength + TagSize), file.AsSpan(headerLength, TagSize), content, file.AsSpan(0, headerLength));
            }

            using var zip = new ZipArchive(new MemoryStream(content), ZipArchiveMode.Read);
            Manifest? manifest = null;
            var entries = new List<BackupEntry>();
            long total = 0;
            foreach (var item in zip.Entries)
            {
                if ((total += item.Length) > MaxBytes)
                {
                    throw new CryptographicException(Damaged);
                }

                using var stream = item.Open();
                using var buffer = new MemoryStream();
                stream.CopyTo(buffer);
                if (item.FullName == ManifestName)
                {
                    manifest = JsonSerializer.Deserialize<Manifest>(buffer.ToArray());
                }
                else
                {
                    entries.Add(new BackupEntry(item.FullName, buffer.ToArray()));
                }
            }

            return manifest is null ? throw new CryptographicException(Damaged) : new BackupContents(manifest.Platform, manifest.Host, manifest.Created, entries);
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException)
        {
            throw new CryptographicException(Damaged, ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(content);
        }
    }

    private static void Add(ZipArchive zip, string name, byte[] content)
    {
        using var stream = zip.CreateEntry(name, CompressionLevel.Optimal).Open();
        stream.Write(content);
    }
}
