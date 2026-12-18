using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Ship.Broker;

/// <summary>
/// Small secrets in the broker's data folder, encrypted with DPAPI for this machine plus a purpose-specific entropy, in
/// files only SYSTEM and Administrators can read or change. DPAPI's machine scope alone would let any local process decrypt
/// them; the file permissions are what keep them to the service and admins.
/// </summary>
internal static class ProtectedFile
{
    public static byte[]? Load(string path, byte[] entropy) =>
        File.Exists(path) ? ProtectedData.Unprotect(File.ReadAllBytes(path), entropy, DataProtectionScope.LocalMachine) : null;

    /// <summary>Encrypts and saves <paramref name="plain"/>, replacing the file in one step. The folder must already exist.</summary>
    public static void Save(string path, byte[] plain, byte[] entropy)
    {
        var encrypted = ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine);
        var temp = path + ".tmp";
        // Created with its final permissions, so it is never readable by others, even briefly.
        using (var stream = new FileInfo(temp).Create(FileMode.Create, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, CreateSecurity()))
        {
            stream.Write(encrypted);
        }

        File.Move(temp, path, overwrite: true);
        new FileInfo(path).SetAccessControl(CreateSecurity());
    }

    private static FileSecurity CreateSecurity()
    {
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var security = new FileSecurity();
        security.SetOwner(administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), administrators })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        return security;
    }
}
