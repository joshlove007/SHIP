using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core;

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

    /// <summary>
    /// Encrypts and saves <paramref name="plain"/>, replacing the file in one step through a staging file of its own (two
    /// saves of the same file at once never share one). The folder must already exist.
    /// </summary>
    public static void Save(string path, byte[] plain, byte[] entropy) =>
        StagedFile.Write(
            path,
            ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine),
            // Created with its final permissions, so it is never readable by others, even briefly.
            staging => new FileInfo(staging).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, CreateSecurity()),
            saved => new FileInfo(saved).SetAccessControl(CreateSecurity()));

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
