using System.Security.Cryptography;
using Ship.Broker.Core.Questions;

namespace Ship.Broker;

/// <summary>
/// The pepper for security answers (<see cref="IAnswerPepper"/>): 32 random bytes created on first use and kept in
/// <c>answer-pepper.bin</c> in the broker's data folder (<see cref="ProtectedFile"/>). It is bound to this DC: if the file is
/// lost (or the folder is discarded as untrusted), answers saved by SHIP stop working and users set them up again.
/// </summary>
internal sealed class AnswerPepperFile : IAnswerPepper
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "answer-pepper.bin");

    private static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes(Ship.Broker.Core.Backup.DpapiBackupFolder.AnswerPepperEntropy);

    private readonly Lock _gate = new();
    private byte[]? _value;

    // Under a lock, so two first requests can't each create a pepper; a failure isn't remembered, so the next request retries.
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

    public AnswerPepperStatus Status =>
        new(true, File.Exists(DefaultPath) ? new DateTimeOffset(File.GetCreationTimeUtc(DefaultPath), TimeSpan.Zero) : null);

    private static byte[] LoadOrCreate()
    {
        if (ProtectedFile.Load(DefaultPath, Entropy) is { Length: 32 } existing)
        {
            return existing;
        }

        if (File.Exists(DefaultPath))
        {
            throw new InvalidOperationException($"{DefaultPath} is damaged. Delete it to create a new one; users will have to set up their security questions again.");
        }

        var pepper = RandomNumberGenerator.GetBytes(32);
        ProtectedFile.Save(DefaultPath, pepper, Entropy);
        return pepper;
    }
}
