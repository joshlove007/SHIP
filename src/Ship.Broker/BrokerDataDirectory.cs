using System.Security.AccessControl;
using System.Security.Principal;

namespace Ship.Broker;

/// <summary>
/// <c>C:\ProgramData\SHIP Broker</c>, which holds the portal address, its certificate pin, the broker's certificate
/// thumbprint, the policy, the encrypted mail password, answer pepper, authenticator key and session ticket key, the encrypted
/// lists of used reset tokens and registration email proofs, and (if configured) the
/// <c>responses</c> folder of encrypted security answers and the <c>authenticators</c> folder of encrypted authenticators,
/// admins' saved queries (<c>queries.json</c>) and which password expiry reminders went out (<c>reminders.json</c>).
/// The LocalSystem service trusts these files, so only SYSTEM and Administrators may change them.
/// </summary>
internal static class BrokerDataDirectory
{
    public static string Path { get; } =
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SHIP Broker");

    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);

    private const FileSystemRights WriteRights =
        FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
        FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    /// <summary>
    /// Makes sure only SYSTEM and Administrators can change the directory. If it already existed without that
    /// protection (for example someone created it before the broker was installed), it is locked down and then emptied,
    /// because nothing inside can be trusted; the broker then has to be paired again. Must run elevated or as SYSTEM.
    /// </summary>
    /// <returns>True when untrusted contents were discarded.</returns>
    public static bool Ensure()
    {
        var directory = new DirectoryInfo(Path);
        if (!directory.Exists)
        {
            directory.Create(CreateSecurity());
            return false;
        }

        if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new InvalidOperationException($"{Path} is a link to another location. Delete it and run the broker again.");
        }

        if (IsTrusted(directory.GetAccessControl()) && directory.EnumerateFileSystemInfos().All(IsTrustedEntry))
        {
            return false;
        }

        // Lock it down first so nothing new can be planted, then throw away whatever was there.
        directory.SetAccessControl(CreateSecurity());
        foreach (var entry in directory.EnumerateFileSystemInfos())
        {
            if (entry is DirectoryInfo subdirectory)
            {
                subdirectory.Delete(recursive: true);
            }
            else
            {
                entry.Delete();
            }
        }

        return true;
    }

    /// <summary>Gives a file SHIP just wrote the same owner check <see cref="Ensure"/> expects (admins' files are owned by the admin themselves on client Windows).</summary>
    public static void Protect(string filePath)
    {
        var security = new FileSecurity();
        security.SetOwner(Administrators);
        security.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
        new FileInfo(filePath).SetAccessControl(security);
    }

    private static DirectorySecurity CreateSecurity()
    {
        var security = new DirectorySecurity();
        security.SetOwner(Administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { LocalSystem, Administrators })
        {
            security.AddAccessRule(new FileSystemAccessRule(
                sid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
        }

        return security;
    }

    /// <summary>A file, or a folder whose contents are all trusted too, that isn't a link and passes <see cref="IsTrusted"/>.</summary>
    private static bool IsTrustedEntry(FileSystemInfo entry) =>
        !entry.Attributes.HasFlag(FileAttributes.ReparsePoint) && entry switch
        {
            FileInfo file => IsTrusted(file.GetAccessControl()),
            DirectoryInfo folder => IsTrusted(folder.GetAccessControl()) && folder.EnumerateFileSystemInfos().All(IsTrustedEntry),
            _ => false,
        };

    /// <summary>Owned by SYSTEM or Administrators, and nobody else is allowed to write to it.</summary>
    private static bool IsTrusted(FileSystemSecurity security)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !IsPrivileged(owner))
        {
            return false;
        }

        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & WriteRights) != 0 &&
                !(rule.IdentityReference is SecurityIdentifier sid && IsPrivileged(sid)))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsPrivileged(SecurityIdentifier sid) => sid.Equals(Administrators) || sid.Equals(LocalSystem);
}
