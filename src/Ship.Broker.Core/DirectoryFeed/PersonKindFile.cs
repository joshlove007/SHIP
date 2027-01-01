using System.Text;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>The admins' person choices in a file (<c>person-kinds.json</c>), replaced in one step with <see cref="StagedFile"/>.</summary>
public sealed class PersonKindFile(string path, Action<string>? secure = null) : IPersonKindStore
{
    public const int MaxBytes = 4 * 1024 * 1024;

    public string? Read()
    {
        var info = new FileInfo(path);
        if (info.Exists && info.Length > MaxBytes)
        {
            throw new IOException($"{path} is larger than {MaxBytes / 1024 / 1024} MB.");
        }

        return PolicyFileText.ReadIfPresent(path);
    }

    public void Write(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (Path.GetDirectoryName(path) is { Length: > 0 } folder)
        {
            Directory.CreateDirectory(folder);
        }

        StagedFile.Write(path, Encoding.UTF8.GetBytes(text), secure: secure);
    }
}
