using System.Security.Cryptography;
using Ship.Portal.Hosting;

namespace Ship.Portal.BotCheck;

/// <summary>
/// The key the portal signs bot check challenges with: 32 random bytes in <c>bot-check/signing.key</c> in the portal's data
/// folder (a folder only the app's own user can open), made on first use. A file that isn't a key is replaced with a new
/// one, which only makes challenges already handed out stop working. A key that can't be read or written makes every check
/// fail (the forms refuse) until it can.
/// </summary>
internal sealed partial class BotCheckKey(string dataPath, ILogger<BotCheckKey> logger)
{
    public const string FolderName = "bot-check";
    public const string FileName = "signing.key";
    public const int Length = 32;

    private readonly Lock _gate = new();
    private byte[]? _key;

    /// <summary>The key; throws (<see cref="IOException"/>, <see cref="UnauthorizedAccessException"/>) when it can't be read or made.</summary>
    public byte[] Get()
    {
        lock (_gate)
        {
            return _key ??= LoadOrCreate();
        }
    }

    private byte[] LoadOrCreate()
    {
        try
        {
            var folder = PrivateDirectory.Ensure(Path.Combine(dataPath, FolderName)).FullName;
            var path = Path.Combine(folder, FileName);
            var replacing = false;
            if (File.Exists(path))
            {
                var stored = File.ReadAllBytes(path);
                if (stored.Length == Length)
                {
                    return stored;
                }

                CryptographicOperations.ZeroMemory(stored);
                replacing = true;
            }

            var key = RandomNumberGenerator.GetBytes(Length);
            var staged = Path.Combine(folder, $"{FileName}.{Guid.NewGuid():N}.tmp");
            File.WriteAllBytes(staged, key);
            File.Move(staged, path, overwrite: true);
            LogKeyCreated(logger, replacing);
            return key;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogKeyUnavailable(logger, ex);
            throw;
        }
    }

    [LoggerMessage(EventId = 1404, Level = LogLevel.Information, Message = "Bot check signing key created (replacing one that wasn't a key: {Replaced}).")]
    private static partial void LogKeyCreated(ILogger logger, bool replaced);

    [LoggerMessage(EventId = 1405, Level = LogLevel.Error, Message = "The bot check signing key can't be read or written, so the forms that need the check refuse until it can.")]
    private static partial void LogKeyUnavailable(ILogger logger, Exception exception);
}
