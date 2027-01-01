using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core;
using Sessions = Ship.Broker.Core.Sessions;

namespace Ship.Broker;

/// <summary>
/// Small secrets in the broker's data folder, encrypted with DPAPI for this machine plus a purpose-specific entropy, in
/// files only SYSTEM and Administrators can read or change. DPAPI's machine scope alone would let any local process decrypt
/// them; the file permissions are what keep them to the service and admins.
/// </summary>
internal static class ProtectedFile
{
    /// <summary>
    /// The file decrypted, or null only when it isn't there. Any other failure to read it (access denied, locked) is thrown,
    /// never taken for "no file".
    /// </summary>
    public static byte[]? Load(string path, byte[] entropy)
    {
        byte[] stored;
        try
        {
            // Delete sharing, as FileReplacement asks of readers: a save replacing this file meanwhile isn't blocked, and
            // this read finishes with the old one.
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            stored = new byte[stream.Length];
            stream.ReadExactly(stored);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }

        return ProtectedData.Unprotect(stored, entropy, DataProtectionScope.LocalMachine);
    }

    /// <summary>
    /// Encrypts and saves <paramref name="plain"/>, replacing the file in one step through a staging file of its own (two
    /// saves of the same file at once never share one). The folder must already exist.
    /// </summary>
    public static void Save(string path, byte[] plain, byte[] entropy) =>
        StagedFile.Write(path, ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine), CreateNew, Secure);

    /// <summary>
    /// How <see cref="Sessions.TicketKeyFile"/> keeps a file the same way: encrypted with DPAPI for this machine and
    /// <paramref name="entropy"/>, created with SYSTEM and Administrators only.
    /// </summary>
    public static Sessions.TicketKeyFileStorage Storage(string path, byte[] entropy) => new(path)
    {
        Protect = plain => ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine),
        Unprotect = stored => ProtectedData.Unprotect(stored, entropy, DataProtectionScope.LocalMachine),
        CreateFile = CreateNew,
        Secure = Secure,
    };

    /// <summary>
    /// Lists of used single-use tokens (<see cref="Sessions.UsedTokenList"/>) in <paramref name="folder"/>, kept the same way:
    /// encrypted with DPAPI for this machine and <paramref name="entropy"/>, SYSTEM and Administrators only.
    /// </summary>
    public static Sessions.UsedTokenStorage UsedTokens(string folder, byte[] entropy) => new(folder)
    {
        Protect = plain => ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine),
        Unprotect = stored => ProtectedData.Unprotect(stored, entropy, DataProtectionScope.LocalMachine),
        CreateFile = CreateNew,
        Secure = Secure,
    };

    // Created with its final permissions, so it is never readable by others, even briefly.
    private static FileStream CreateNew(string path) =>
        new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, CreateSecurity());

    private static void Secure(string path) => new FileInfo(path).SetAccessControl(CreateSecurity());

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
