using System.Security.AccessControl;
using System.Security.Principal;

namespace Ship.Broker;

/// <summary>
/// The install folder checks of <c>install-broker.ps1</c> (<c>Get-UntrustedReason</c> and <c>Lock-InstallDirectory</c>), in C#
/// for the updater. A folder is trusted when nothing in it is a link, everything is owned by SYSTEM, Administrators or
/// TrustedInstaller, and nobody else may change, delete, re-permission or take over anything in it. Permissions are never
/// repaired: a handle opened before a repair keeps its access, so an untrusted folder is refused instead.
/// </summary>
internal static class WindowsFolderTrust
{
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    // As install-broker.ps1's $ChangeRights: every right that changes something, plus GENERIC_WRITE and GENERIC_ALL.
    private const long ChangeRights =
        (long)(FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership) | 0x50000000L;

    /// <summary>Why <paramref name="path"/> (a folder or file, and everything in it) can't be trusted, or null. Null when it doesn't exist.</summary>
    public static string? UntrustedReason(string path)
    {
        var current = path;
        try
        {
            if (!Directory.Exists(path) && !File.Exists(path))
            {
                return null;
            }

            var pending = new Queue<string>([path]);
            while (pending.TryDequeue(out var next))
            {
                current = next;
                FileSystemInfo item = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
                if (item.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    return $"{current} is a link";
                }

                FileSystemSecurity security = item is DirectoryInfo folder ? folder.GetAccessControl() : ((FileInfo)item).GetAccessControl();
                if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !IsTrusted(owner))
                {
                    return $"{current} isn't owned by SYSTEM or Administrators";
                }

                foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
                {
                    // Inherit-only entries (such as CREATOR OWNER) don't apply to this item; what they give children is checked there.
                    if (rule.AccessControlType != AccessControlType.Allow || rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) ||
                        ((long)rule.FileSystemRights & ChangeRights) == 0)
                    {
                        continue;
                    }

                    if (rule.IdentityReference is not SecurityIdentifier sid || !IsTrusted(sid))
                    {
                        return $"{rule.IdentityReference.Value} can change {current}";
                    }
                }

                if (item is DirectoryInfo directory)
                {
                    foreach (var child in directory.EnumerateFileSystemInfos())
                    {
                        pending.Enqueue(child.FullName);
                    }
                }
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or IdentityNotMappedException)
        {
            return $"{current} couldn't be checked ({ex.Message})";
        }
    }

    /// <summary>
    /// Makes a new, empty folder with the install folder's ACL: owned by Administrators, nothing inherited, SYSTEM and
    /// Administrators full control, Users read and run.
    /// </summary>
    /// <exception cref="IOException">It already exists.</exception>
    public static void CreateLocked(string path)
    {
        if (Directory.Exists(path) || File.Exists(path))
        {
            throw new IOException($"{path} already exists.");
        }

        var security = new DirectorySecurity();
        security.SetOwner(Administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(LocalSystem, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).Create(security);
    }

    /// <summary>Deletes a folder, but only one that passes <see cref="UntrustedReason"/> (so the delete follows no links).</summary>
    /// <exception cref="IOException">It can't be trusted.</exception>
    public static void DeleteTrusted(string path)
    {
        if (UntrustedReason(path) is { } reason)
        {
            throw new IOException($"{reason}, so it wasn't deleted");
        }

        if (Directory.Exists(path))
        {
            Directory.Delete(path, recursive: true);
        }
    }

    /// <summary>Renames a folder, retrying for a moment while a service that just stopped lets go of it (as Rename-WithRetry).</summary>
    public static void RenameWithRetry(string from, string to)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                Directory.Move(from, to);
                return;
            }
            catch (IOException) when (attempt < 10)
            {
                Thread.Sleep(TimeSpan.FromSeconds(1));
            }
            catch (UnauthorizedAccessException) when (attempt < 10)
            {
                Thread.Sleep(TimeSpan.FromSeconds(1));
            }
        }
    }

    private static bool IsTrusted(SecurityIdentifier sid) => sid.Equals(LocalSystem) || sid.Equals(Administrators) || sid.Equals(TrustedInstaller);
}
