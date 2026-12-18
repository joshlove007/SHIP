using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Ship.Broker;

/// <summary>
/// The SMTP password, encrypted with DPAPI for this machine (plus SHIP's own entropy) in a file only SYSTEM and
/// Administrators can read. DPAPI's machine scope alone would let any local process decrypt it; the file's permissions
/// are what keep it to the service and admins.
/// </summary>
internal static class MailPassword
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "mail-password.bin");

    private static readonly byte[] Entropy = "SHIP Broker SMTP password v1"u8.ToArray();

    public static bool Exists(string path) => File.Exists(path);

    /// <summary>Removes the stored password (no error when there is none).</summary>
    public static void Delete(string path) => File.Delete(path);

    /// <summary>Saves the password. Call <see cref="BrokerDataDirectory.Ensure"/> first.</summary>
    public static void Save(string path, string password)
    {
        var plain = Encoding.UTF8.GetBytes(password);
        try
        {
            var encrypted = ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);
            var temp = path + ".tmp";
            // Created with its final permissions, so the encrypted password is never readable by others, even briefly.
            using (var stream = new FileInfo(temp).Create(FileMode.Create, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, CreateSecurity()))
            {
                stream.Write(encrypted);
            }

            File.Move(temp, path, overwrite: true);
            new FileInfo(path).SetAccessControl(CreateSecurity());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static string? Load(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        var plain = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.LocalMachine);
        try
        {
            return Encoding.UTF8.GetString(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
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
