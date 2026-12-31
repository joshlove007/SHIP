using System.Security.Cryptography;

namespace Ship.Broker.Linux.Storage;

/// <summary>
/// A 32 byte random key in a file only the broker can read, created on first use. Under a lock, so two first requests can't
/// each create one; a failure isn't remembered, so the next request tries again. A file of any other length is damaged and is
/// never replaced on its own, because replacing it would silently make everything signed or sealed with the old key unreadable.
/// </summary>
internal sealed class RandomKeyFile(string path, string lossConsequence)
{
    public const int Length = 32;

    private readonly Lock _gate = new();
    private byte[]? _value;

    public string Path { get; } = path;

    public ReadOnlyMemory<byte> Value
    {
        get
        {
            lock (_gate)
            {
                return _value ??= LoadOrCreate();
            }
        }
    }

    /// <summary>When the file was made, or null when it doesn't exist yet. Reading it never creates the key.</summary>
    public DateTimeOffset? CreatedAt => File.Exists(Path) ? new DateTimeOffset(File.GetCreationTimeUtc(Path), TimeSpan.Zero) : null;

    private byte[] LoadOrCreate()
    {
        if (File.Exists(Path))
        {
            var existing = File.ReadAllBytes(Path);
            if (existing.Length == Length)
            {
                return existing;
            }

            CryptographicOperations.ZeroMemory(existing);
            throw new InvalidOperationException($"{Path} is damaged. Delete it to create a new one; {lossConsequence}.");
        }

        var key = RandomNumberGenerator.GetBytes(Length);
        try
        {
            using (var stream = PrivateFiles.Create(Path))
            {
                stream.Write(key);
            }
        }
        catch (IOException) when (File.Exists(Path))
        {
            // Another process created it between the check and here (a second broker on the same folder): use theirs.
            CryptographicOperations.ZeroMemory(key);
            return LoadOrCreate();
        }

        return key;
    }
}
