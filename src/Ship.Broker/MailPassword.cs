using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Ship.Broker.Core.Mail;

namespace Ship.Broker;

/// <summary>
/// The SMTP password file, <c>mail-password.bin</c>: the password and the fingerprint of the server it's for, encrypted
/// together with DPAPI for this machine (plus SHIP's own entropy), in a file only SYSTEM and Administrators can read. DPAPI's
/// machine scope alone would let any local process decrypt it; the file's permissions are what keep it to the service and
/// admins. The format and the one-step replacement are in <see cref="MailPasswordFile"/>.
/// </summary>
internal sealed class MailPassword(byte[] entropy) : IMailPasswordProtection
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "mail-password.bin");

    private static readonly byte[] MailEntropy = System.Text.Encoding.UTF8.GetBytes(Ship.Broker.Core.Backup.DpapiBackupFolder.MailPasswordEntropy);

    /// <summary>The password file in the settings folder. Call <see cref="BrokerDataDirectory.Ensure"/> before saving.</summary>
    public static MailPasswordFile Open() => new(DefaultPath, new MailPassword(MailEntropy));

    /// <summary>
    /// A push channel's token (<c>push-ntfy-token.bin</c> and the like) in the settings folder, in the same format and with the
    /// same protection as the SMTP password, but its own entropy.
    /// </summary>
    public static MailPasswordFile OpenPushToken(string fileName) =>
        new(Path.Combine(BrokerDataDirectory.Path, fileName), new MailPassword(Encoding.UTF8.GetBytes(Ship.Broker.Core.Backup.DpapiBackupFolder.PushTokenEntropy + fileName)));

    public byte[] Protect(byte[] plain) => ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(byte[] protectedData) => ProtectedData.Unprotect(protectedData, entropy, DataProtectionScope.LocalMachine);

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