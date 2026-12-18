using System.Security.AccessControl;
using System.Security.Principal;

namespace Ship.Broker;

/// <summary>
/// <c>C:\ProgramData\SHIP Broker</c>, which holds the portal address, its certificate pin and the broker's certificate
/// thumbprint. The LocalSystem service trusts these files, so only SYSTEM and Administrators may change them.
/// </summary>
internal static class BrokerDataDirectory
{
    public static string Path { get; } =
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SHIP Broker");

    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);

    /// <summary>
    /// Creates the directory, or takes over an existing one: owner Administrators, only SYSTEM and Administrators allowed,
    /// no inherited permissions. Files already inside lose any explicit permissions, in case someone created the folder or
    /// planted files before the broker was installed. Must run elevated or as SYSTEM.
    /// </summary>
    public static void Ensure()
    {
        var directory = new DirectoryInfo(Path);
        if (directory.Exists && directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new InvalidOperationException($"{Path} is a link to another location. Delete it and run the broker again.");
        }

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

        if (directory.Exists)
        {
            directory.SetAccessControl(security);
        }
        else
        {
            directory.Create(security);
        }

        foreach (var entry in directory.EnumerateFileSystemInfos())
        {
            if (entry is not FileInfo file || file.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new InvalidOperationException($"Unexpected item {entry.FullName}. Remove it and run the broker again.");
            }

            // An empty, unprotected DACL means the file only gets the directory's inherited permissions.
            var fileSecurity = new FileSecurity();
            fileSecurity.SetOwner(Administrators);
            fileSecurity.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            file.SetAccessControl(fileSecurity);
        }
    }
}
