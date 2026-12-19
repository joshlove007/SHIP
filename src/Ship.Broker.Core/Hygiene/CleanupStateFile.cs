using System.Text;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// The cleanup state in a file (<c>cleanup.json</c> in the broker's data folder), replaced in one step with
/// <see cref="StagedFile"/>. Only a missing file counts as "nothing yet": one that can't be read, or is larger than
/// <see cref="MaxBytes"/>, stops scheduled runs (and who was warned when) instead of starting over.
/// </summary>
/// <param name="secure">Runs on the file once it's in place (for example to give it the data folder's owner).</param>
public sealed class CleanupStateFile(string path, Action<string>? secure = null) : ICleanupStore
{
    public const int MaxBytes = 32 * 1024 * 1024;

    public string Path { get; } = path;

    public string? Read()
    {
        var info = new FileInfo(Path);
        if (info.Exists && info.Length > MaxBytes)
        {
            throw new IOException($"{Path} is larger than {MaxBytes / 1024 / 1024} MB.");
        }

        return PolicyFileText.ReadIfPresent(Path);
    }

    public void Write(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (System.IO.Path.GetDirectoryName(Path) is { Length: > 0 } folder)
        {
            Directory.CreateDirectory(folder);
        }

        StagedFile.Write(Path, Encoding.UTF8.GetBytes(text), secure: secure);
    }
}
