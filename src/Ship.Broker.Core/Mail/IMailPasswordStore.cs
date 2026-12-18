namespace Ship.Broker.Core.Mail;

/// <summary>
/// Where the host keeps the SMTP password (on a DC: encrypted with DPAPI in a file only SYSTEM and Administrators can read),
/// together with the fingerprint of the mail server it was entered for (see <see cref="MailCredentials.Endpoint"/>).
/// </summary>
public interface IMailPasswordStore
{
    bool Exists { get; }

    /// <summary>The fingerprint the password was saved with, or null when there's none (or no password).</summary>
    string? Endpoint { get; }

    void Save(string password, string endpoint);

    /// <summary>The password, or null when none is stored.</summary>
    string? Load();

    void Delete();
}
