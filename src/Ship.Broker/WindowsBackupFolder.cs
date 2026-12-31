using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core.Backup;

namespace Ship.Broker;

/// <summary>
/// What the Windows broker backs up (<see cref="DpapiBackupFolder"/>). The default folder is in the data folder, so only
/// SYSTEM and Administrators can ever have put anything there.
/// </summary>
internal sealed class WindowsBackupFolder() : DpapiBackupFolder(BrokerDataDirectory.Path)
{
    public override string DefaultFolder => Path.Combine(BrokerDataDirectory.Path, "backups");

    public override void Write(string path, byte[] stored)
    {
        CreateFolder(Path.GetDirectoryName(path)!);
        var temp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = CreateFile(temp))
            {
                stream.Write(stored);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    public override void WriteNew(string path, byte[] content)
    {
        CreateFolder(Path.GetDirectoryName(path)!);

        // Written next to it first, so a full disk never leaves half a backup with a backup's name.
        var partial = path + ".part";
        File.Delete(partial);
        try
        {
            using (var stream = CreateFile(partial))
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

    protected override byte[] Protect(byte[] plain, byte[] entropy) => ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine);

    protected override byte[] Unprotect(byte[] sealedBytes, byte[] entropy) => ProtectedData.Unprotect(sealedBytes, entropy, DataProtectionScope.LocalMachine);

    // SYSTEM and Administrators only, and owned by Administrators, which the data folder's check insists on. Missing parents
    // are made the same way, one at a time, so none of them is left owned by the admin who ran a restore.
    private static void CreateFolder(string path)
    {
        if (Directory.Exists(path))
        {
            return;
        }

        if (Path.GetDirectoryName(path) is { Length: > 0 } parent)
        {
            CreateFolder(parent);
        }

        var security = new DirectorySecurity();
        security.SetOwner(Administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { LocalSystem, Administrators })
        {
            security.AddAccessRule(new FileSystemAccessRule(
                sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        new DirectoryInfo(path).Create(security);
    }

    private static FileStream CreateFile(string path)
    {
        var security = new FileSecurity();
        security.SetOwner(Administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { LocalSystem, Administrators })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, security);
    }

    private static SecurityIdentifier Administrators => new(WellKnownSidType.BuiltinAdministratorsSid, null);

    private static SecurityIdentifier LocalSystem => new(WellKnownSidType.LocalSystemSid, null);
}
