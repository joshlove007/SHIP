using System.Security.Cryptography;
using Ship.Broker.Core.Questions;
using Ship.Ldap;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// The pepper for security answers in direct LDAP mode: 32 random bytes created on first use in <c>answer-pepper.bin</c> in
/// the portal's key folder, readable only by the app. Losing it means users set up their security questions again.
/// </summary>
internal sealed class AnswerPepperKeyFile(string keysPath) : IAnswerPepper
{
    private readonly string _path = Path.Combine(keysPath, "answer-pepper.bin");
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
        new(true, File.Exists(_path) ? new DateTimeOffset(File.GetCreationTimeUtc(_path), TimeSpan.Zero) : null, AnswerPepperStatus.InThePortalsKeyFolder);

    private byte[] LoadOrCreate()
    {
        if (File.Exists(_path))
        {
            var existing = File.ReadAllBytes(_path);
            return existing.Length == 32
                ? existing
                : throw new InvalidOperationException($"{_path} is damaged. Delete it to create a new one; users will have to set up their security questions again.");
        }

        var pepper = RandomNumberGenerator.GetBytes(32);
        using (var stream = PrivateFile.Create(_path))
        {
            stream.Write(pepper);
        }

        return pepper;
    }
}
