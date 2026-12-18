using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Ship.Broker;

/// <summary>
/// The SMTP password, encrypted with DPAPI for this machine (plus SHIP's own entropy) in a file only SYSTEM and
/// Administrators can read. DPAPI's machine scope alone would let any local process decrypt it; the file's permissions
/// are what keep it to the service and admins. Next to it, <c>mail-password.endpoint</c> (same permissions) holds the fingerprint
/// of the server the password was entered for, so it's never sent anywhere else (see <see cref="Ship.Broker.Core.Mail.MailCredentials"/>).
/// </summary>
internal static class MailPassword
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "mail-password.bin");

    private static readonly byte[] Entropy = "SHIP Broker SMTP password v1"u8.ToArray();

    public static bool Exists(string path) => File.Exists(path);

    /// <summary>Removes the stored password and its server fingerprint (no error when there is none).</summary>
    public static void Delete(string path)
    {
        File.Delete(path);
        File.Delete(EndpointPath(path));
    }

    /// <summary>The fingerprint of the server the password was saved for, or null.</summary>
    public static string? ReadEndpoint(string path) =>
        File.Exists(EndpointPath(path)) ? File.ReadAllText(EndpointPath(path), Encoding.UTF8).Trim() : null;

    /// <summary>
    /// Saves the password for the server <paramref name="endpoint"/> identifies. Call <see cref="BrokerDataDirectory.Ensure"/>
    /// first. The fingerprint is written first, so a save cut short leaves a mismatch (password held back), never a password
    /// bound to the wrong server.
    /// </summary>
    public static void Save(string path, string password, string endpoint)
    {
        var plain = Encoding.UTF8.GetBytes(password);
        try
        {
            WriteProtected(EndpointPath(path), Encoding.UTF8.GetBytes(endpoint));
            WriteProtected(path, ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static string EndpointPath(string path) => Path.ChangeExtension(path, ".endpoint");

    private static void WriteProtected(string path, byte[] content)
    {
        var temp = path + ".tmp";
        // Created with its final permissions, so it's never readable (or writable) by others, even briefly.
        using (var stream = new FileInfo(temp).Create(FileMode.Create, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, CreateSecurity()))
        {
            stream.Write(content);
        }

        File.Move(temp, path, overwrite: true);
        new FileInfo(path).SetAccessControl(CreateSecurity());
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
