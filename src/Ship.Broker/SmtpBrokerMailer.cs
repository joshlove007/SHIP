using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;
using Ship.Broker.Core;

namespace Ship.Broker;

internal enum MailSecurity
{
    /// <summary>Plain connection upgraded with STARTTLS (usually port 587). Fails if the server doesn't offer it.</summary>
    StartTls,

    /// <summary>TLS from the first byte (usually port 465).</summary>
    SslOnConnect,

    /// <summary>No encryption at all. Only used when policy.json says so explicitly.</summary>
    None,
}

/// <summary>The "Mail" section of policy.json. The SMTP password is not in there; see <see cref="MailPassword"/>.</summary>
internal sealed class MailSettings
{
    public const string SectionName = "Mail";

    public string? Host { get; set; }

    /// <summary>Defaults to 587 for STARTTLS, 465 for SslOnConnect and 25 for None.</summary>
    public int? Port { get; set; }

    public MailSecurity Security { get; set; } = MailSecurity.StartTls;

    public string? From { get; set; }

    public string? FromName { get; set; }

    /// <summary>Leave empty for a server that doesn't need a sign-in.</summary>
    public string? Username { get; set; }

    public int EffectivePort => Port is > 0 and <= 65535 ? Port.Value : Security switch
    {
        MailSecurity.SslOnConnect => 465,
        MailSecurity.None => 25,
        _ => 587,
    };

    public bool HasServer => !string.IsNullOrWhiteSpace(Host) && From is not null && MailboxAddress.TryParse(From, out _);
}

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

/// <summary>Sends the broker's mail over SMTP. The server's certificate is validated normally; there is no way to turn that off.</summary>
internal sealed class SmtpBrokerMailer(IOptions<MailSettings> settings, string passwordPath) : IBrokerMailer
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public SmtpBrokerMailer(IOptions<MailSettings> settings)
        : this(settings, MailPassword.DefaultPath)
    {
    }

    public bool IsConfigured
    {
        get
        {
            var mail = settings.Value;
            return mail.HasServer && (string.IsNullOrWhiteSpace(mail.Username) || MailPassword.Exists(passwordPath));
        }
    }

    public async Task SendAsync(BrokerMail mail, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(mail);
        var options = settings.Value;
        if (!options.HasServer)
        {
            throw new InvalidOperationException("Mail isn't configured on the broker.");
        }

        using var message = new MimeMessage();
        var from = MailboxAddress.Parse(options.From!);
        from.Name = !string.IsNullOrWhiteSpace(options.FromName) ? options.FromName : string.IsNullOrEmpty(from.Name) ? "SHIP" : from.Name;
        message.From.Add(from);
        message.To.Add(MailboxAddress.Parse(mail.To));
        message.Subject = mail.Subject;
        message.Body = new BodyBuilder { TextBody = mail.TextBody, HtmlBody = mail.HtmlBody }.ToMessageBody();

        using var client = new SmtpClient { Timeout = (int)Timeout.TotalMilliseconds };
        var security = options.Security switch
        {
            MailSecurity.SslOnConnect => SecureSocketOptions.SslOnConnect,
            MailSecurity.None => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };
        await client.ConnectAsync(options.Host!, options.EffectivePort, security, cancellationToken);
        if (!string.IsNullOrWhiteSpace(options.Username))
        {
            var password = MailPassword.Load(passwordPath)
                ?? throw new InvalidOperationException("The SMTP password isn't set. Run: ship-broker mail set-password");
            await client.AuthenticateAsync(options.Username, password, cancellationToken);
        }

        await client.SendAsync(new SmtpSendRequest(message), cancellationToken);
        await client.DisconnectAsync(quit: true, cancellationToken);
    }
}
