using System.Text;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// The reminder state in a file (<c>reminders.json</c> in the broker's data folder, or the key folder in direct LDAP mode),
/// replaced in one step with <see cref="StagedFile"/>. Only a missing file counts as "nothing sent yet": one that can't be
/// read, or is larger than <see cref="MaxBytes"/>, stops reminders instead of starting over and sending them all again.
/// </summary>
/// <param name="secure">Runs on the file once it's in place (for example to give it the data folder's owner).</param>
public sealed class ReminderStateFile(string path, Action<string>? secure = null) : IReminderStateStore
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
