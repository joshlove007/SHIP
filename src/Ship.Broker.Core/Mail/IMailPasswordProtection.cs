namespace Ship.Broker.Core.Mail;

/// <summary>
/// How <see cref="MailPasswordFile"/> protects its content: on a DC, DPAPI for the machine plus a file only SYSTEM and
/// Administrators can open.
/// </summary>
public interface IMailPasswordProtection
{
    byte[] Protect(byte[] plain);

    byte[] Unprotect(byte[] protectedData);

    /// <summary>Creates a new file that already has its final permissions, so the content is never readable by others.</summary>
    Stream Create(string path);

    /// <summary>Applies the final permissions again after the file has replaced the old one.</summary>
    void Secure(string path);
}