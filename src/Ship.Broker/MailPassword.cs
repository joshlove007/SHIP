using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core.Mail;

namespace Ship.Broker;

/// <summary>
/// The SMTP password file, <c>mail-password.bin</c>: the password and the fingerprint of the server it's for, encrypted
/// together with DPAPI for this machine (plus SHIP's own entropy), in a file only SYSTEM and Administrators can read. DPAPI's
/// machine scope alone would let any local process decrypt it; the file's permissions are what keep it to the service and
/// admins. The format and the one-step replacement are in <see cref="MailPasswordFile"/>.
/// </summary>
internal sealed class MailPassword : IMailPasswordProtection
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "mail-password.bin");

    private static readonly byte[] Entropy = "SHIP Broker SMTP password v1"u8.ToArray();

    /// <summary>The password file in the settings folder. Call <see cref="BrokerDataDirectory.Ensure"/> before saving.</summary>
    public static MailPasswordFile Open() => new(DefaultPath, new MailPassword());

    public byte[] Protect(byte[] plain) => ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(byte[] protectedData) => ProtectedData.Unprotect(protectedData, Entropy, DataProtectionScope.LocalMachine);

    public Stream Create(string path) =>
        new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, CreateSecurity());

    public void Secure(string path) => new FileInfo(path).SetAccessControl(CreateSecurity());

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