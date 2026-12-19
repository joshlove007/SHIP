using Microsoft.AspNetCore.DataProtection;
using Ship.Broker.Core.Mail;
using Ship.Ldap;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// How the SMTP password file is protected in direct LDAP mode: encrypted with the portal's data protection keys, in a file
/// only the app can read. The format and the one-step replacement are <see cref="MailPasswordFile"/>'s, as on a DC.
/// </summary>
/// <param name="purpose">Another purpose for another secret in the same format (a push channel's token).</param>
internal sealed class DataProtectedMailPassword(IDataProtectionProvider provider, string purpose = "Ship.DirectLdap.MailPassword.v1") : IMailPasswordProtection
{
    private readonly IDataProtector _protector = provider.CreateProtector(purpose);

    public byte[] Protect(byte[] plain) => _protector.Protect(plain);

    public byte[] Unprotect(byte[] protectedData) => _protector.Unprotect(protectedData);

    public Stream Create(string path) => PrivateFile.Create(path);

    public void Secure(string path) => PrivateFile.Secure(path);
}
