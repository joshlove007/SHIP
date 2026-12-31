using Ship.Broker.Core.Backup;

namespace Ship.Broker.Linux.Storage;

/// <summary>
/// What a Linux broker backs up: besides the common files, the LDAP settings and <c>master.key</c>, which seals the others as
/// they are on disk. Left out: the OpenID Connect signing keys (apps pin a new one after a rebuild), the pairing with the
/// portal (pair again), session and "Wasn't me" keys and used-link lists (made again), and the activity log.
/// </summary>
internal sealed class LinuxBackupSource(BrokerFolder folder) : BackupFolder(folder.Path)
{
    private const string MasterKey = "master.key";

    public override string Platform => "linux";

    public override string DefaultFolder => folder.In("backups");

    protected override IReadOnlyList<string> OwnFiles => [MasterKey, "ldap.json"];

    protected override string PolicyPath => folder.PolicyPath;

    public override void Write(string path, byte[] stored)
    {
        CreateParent(path);
        PrivateFiles.Replace(path, stored);
    }

    public override void WriteNew(string path, byte[] content)
    {
        CreateParent(path);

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

    // The signing keys aren't in a backup and are sealed with the master key here. Under another master key they can't be
    // read, so they're moved aside and the broker makes new ones.
    public override void BeforeRestore(IReadOnlyDictionary<string, byte[]> restored, string aside, TextWriter output)
    {
        var current = folder.In(MasterKey);
        if (!restored.TryGetValue(MasterKey, out var master) || !File.Exists(current) || File.ReadAllBytes(current).AsSpan().SequenceEqual(master))
        {
            return;
        }

        var moved = false;
        PrivateFiles.CreateFolder(aside);
        if (Directory.Exists(folder.In("oidc")))
        {
            Directory.Move(folder.In("oidc"), Path.Combine(aside, "oidc"));
            moved = true;
        }

        if (File.Exists(folder.In("oidc-keys.json")))
        {
            File.Move(folder.In("oidc-keys.json"), Path.Combine(aside, "oidc-keys.json"));
            moved = true;
        }

        if (moved)
        {
            output.WriteLine("The \"Sign in with SHIP\" signing keys here don't go with the backup's master key, so they were moved aside. New ones are made; apps that pin the key need the new one.");
        }
    }

    public override void UndoBeforeRestore(string aside)
    {
        if (Directory.Exists(Path.Combine(aside, "oidc")))
        {
            Directory.Move(Path.Combine(aside, "oidc"), folder.In("oidc"));
        }

        if (File.Exists(Path.Combine(aside, "oidc-keys.json")))
        {
            File.Move(Path.Combine(aside, "oidc-keys.json"), folder.In("oidc-keys.json"));
        }
    }

    private static void CreateParent(string path)
    {
        var parent = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(parent))
        {
            PrivateFiles.CreateFolder(parent);
        }
    }
}
