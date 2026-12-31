using Ship.Broker.Core.Backup;

namespace Ship.Broker.Linux.Storage;

/// <summary>
/// What a Linux broker backs up: the policy and LDAP settings, the keys users' data depends on, and the state files. Named
/// one by one on purpose, so nothing new goes in by accident. Left out: the OpenID Connect signing keys (apps pin a new one
/// after a rebuild), the pairing with the portal (pair again), session and "Wasn't me" keys and used-link lists (made
/// again), and the activity log.
/// </summary>
internal sealed class LinuxBackupSource(BrokerFolder folder) : IBackupSource
{
    private static readonly string[] Files =
    [
        "master.key", "answer-pepper.bin", "authenticator-key.bin", "mail-password.bin", "queries.json", "reminders.json", "cleanup.json", "family.json",
        "offboard.json", "invites.json",
        "alerts.json", "alert-webhook-secret.bin",
    ];

    private static readonly string[] Folders = ["authenticators", "responses", "push"];

    private const string PolicyName = "policy.json";
    private const string LdapName = "ldap.json";

    public string DefaultFolder => folder.In("backups");

    /// <summary>Whether a restore may write this name, and where. Anything else in a backup is refused.</summary>
    public string? PathOf(string name)
    {
        if (name == PolicyName)
        {
            return folder.PolicyPath;
        }

        if (name == LdapName || Files.Contains(name, StringComparer.Ordinal) || IsPushToken(name))
        {
            return folder.In(name);
        }

        var parts = name.Split('/');
        return parts.Length == 2 && Folders.Contains(parts[0], StringComparer.Ordinal) && IsPlainName(parts[1])
            ? Path.Combine(folder.In(parts[0]), parts[1])
            : null;
    }

    public IReadOnlyList<BackupEntry> Collect()
    {
        var entries = new List<BackupEntry>();
        Add(entries, PolicyName, folder.PolicyPath);
        foreach (var file in Directory.EnumerateFiles(folder.Path))
        {
            var name = Path.GetFileName(file);
            if (name == LdapName || Files.Contains(name, StringComparer.Ordinal) || IsPushToken(name))
            {
                Add(entries, name, file);
            }
        }

        foreach (var sub in Folders.Where(sub => Directory.Exists(folder.In(sub))))
        {
            foreach (var file in Directory.EnumerateFiles(folder.In(sub), "*", new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint }))
            {
                var name = $"{sub}/{Path.GetFileName(file)}";
                if (PathOf(name) is not null)
                {
                    Add(entries, name, file);
                }
            }
        }

        return entries;
    }

    public void WriteNew(string path, byte[] content)
    {
        var parent = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(parent))
        {
            PrivateFiles.CreateFolder(parent);
        }

        // Written next to it first, so a full disk never leaves half a backup with a backup's name.
        var partial = path + ".part";
        File.Delete(partial);
        try
        {
            using (var stream = PrivateFiles.Create(partial))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }

            File.Move(partial, path);
        }
        finally
        {
            File.Delete(partial);
        }
    }

    private static bool IsPushToken(string name) =>
        name.StartsWith("push-", StringComparison.Ordinal) && name.EndsWith("-token.bin", StringComparison.Ordinal) && IsPlainName(name);

    // The names SHIP gives per-user files (a SID and .bin, or the authenticator store's): no folders, nothing hidden, no temporaries.
    private static bool IsPlainName(string name) =>
        name.Length is > 0 and <= 200 && name[0] != '.' && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') &&
        !name.EndsWith(".tmp", StringComparison.Ordinal);

    // A file that goes away while being read (a user removed their authenticator) is simply not in the backup.
    private static void Add(List<BackupEntry> entries, string name, string path)
    {
        try
        {
            entries.Add(new BackupEntry(name, File.ReadAllBytes(path)));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
        }
    }
}
