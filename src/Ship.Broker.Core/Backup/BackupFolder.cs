namespace Ship.Broker.Core.Backup;

/// <summary>
/// A broker's data folder as a backup sees it: which files go in, named one by one so nothing new goes in by accident, and
/// how each is written back. The per-user folders and state files are the same on every broker.
/// </summary>
public abstract class BackupFolder(string folder) : IBackupSource
{
    public const string PolicyName = "policy.json";

    private static readonly string[] CommonFiles = ["answer-pepper.bin", "authenticator-key.bin", "mail-password.bin", "queries.json", "reminders.json", "cleanup.json", "family.json", "offboard.json", "invites.json",
        "alerts.json", "alert-webhook-secret.bin", "person-kinds.json"];

    private static readonly string[] Folders = ["authenticators", "responses", "push", "passkeys"];

    public string Folder { get; } = folder;

    /// <summary>Which broker made a backup; only the same kind restores it, because they keep secrets differently.</summary>
    public abstract string Platform { get; }

    public abstract string DefaultFolder { get; }

    /// <summary>Files in the data folder this kind of broker has besides the common ones.</summary>
    protected virtual IReadOnlyList<string> OwnFiles => [];

    protected virtual string PolicyPath => Path.Combine(Folder, PolicyName);

    /// <summary>Whether a restore may write this name, and where. Anything else in a backup is refused.</summary>
    public string? PathOf(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name == PolicyName)
        {
            return PolicyPath;
        }

        if (IsRootFile(name))
        {
            return Path.Combine(Folder, name);
        }

        var parts = name.Split('/');
        return parts.Length == 2 && Folders.Contains(parts[0], StringComparer.Ordinal) && IsPlainName(parts[1])
            ? Path.Combine(Folder, parts[0], parts[1])
            : null;
    }

    /// <summary>The names of what's there now.</summary>
    public IReadOnlyList<string> Names()
    {
        var names = new List<string>();
        if (File.Exists(PolicyPath))
        {
            names.Add(PolicyName);
        }

        if (Directory.Exists(Folder))
        {
            names.AddRange(Directory.EnumerateFiles(Folder).Select(file => Path.GetFileName(file)).Where(IsRootFile));
        }

        foreach (var sub in Folders.Where(sub => Directory.Exists(Path.Combine(Folder, sub))))
        {
            var files = Directory.EnumerateFiles(Path.Combine(Folder, sub), "*", new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint });
            names.AddRange(files.Select(file => $"{sub}/{Path.GetFileName(file)}").Where(name => PathOf(name) is not null));
        }

        return names;
    }

    public IReadOnlyList<BackupEntry> Collect()
    {
        var entries = new List<BackupEntry>();
        foreach (var name in Names())
        {
            // A file that goes away while being read (a user removed their authenticator) is simply not in the backup.
            try
            {
                entries.Add(new BackupEntry(name, Open(name, File.ReadAllBytes(PathOf(name)!))));
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
            }
        }

        return entries;
    }

    public abstract void WriteNew(string path, byte[] content);

    /// <summary>A file's content as a backup keeps it: in clear, so another computer can seal it again.</summary>
    public virtual byte[] Open(string name, byte[] stored) => stored;

    /// <summary>The reverse of <see cref="Open"/>, on this computer.</summary>
    public virtual byte[] Seal(string name, byte[] content) => content;

    /// <summary>Writes a file only the broker can read, in one step, making its folder if needed.</summary>
    public abstract void Write(string path, byte[] stored);

    /// <summary>Anything that has to move out of the way before <paramref name="restored"/> is written.</summary>
    public virtual void BeforeRestore(IReadOnlyDictionary<string, byte[]> restored, string aside, TextWriter output)
    {
    }

    /// <summary>Moves back whatever <see cref="BeforeRestore"/> moved to <paramref name="aside"/>, after a restore that failed.</summary>
    public virtual void UndoBeforeRestore(string aside)
    {
    }

    // The names SHIP gives per-user files (a SID and .bin): no folders, nothing hidden, no temporaries.
    protected static bool IsPlainName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.Length is > 0 and <= 200 && name[0] != '.' && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') &&
               !name.EndsWith(".tmp", StringComparison.Ordinal);
    }

    protected static bool IsPushToken(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.StartsWith("push-", StringComparison.Ordinal) && name.EndsWith("-token.bin", StringComparison.Ordinal) && IsPlainName(name);
    }

    private bool IsRootFile(string name) =>
        CommonFiles.Contains(name, StringComparer.Ordinal) || OwnFiles.Contains(name, StringComparer.Ordinal) || IsPushToken(name);
}
