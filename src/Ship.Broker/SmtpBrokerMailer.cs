using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Ship.Broker.Core;
using Ship.Broker.Core.Mail;

namespace Ship.Broker;

/// <summary>Sends the broker's mail over SMTP. The server's certificate is validated normally; there is no way to turn that off.</summary>
/// <param name="settings">The Mail policy as it is now, read for every message so a change applies to the next one; null while
/// the Mail section can't be used, which counts as mail not configured.</param>
/// <param name="passwordFor">The stored password, only for the server it was saved for (see <see cref="MailCredentials"/>).</param>
/// <param name="hasPassword">Whether a password is stored at all.</param>
internal sealed class SmtpBrokerMailer(Func<MailPolicy?> settings, Func<MailPolicy, string> passwordFor, Func<bool> hasPassword) : IBrokerMailer
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public bool IsConfigured
    {
        get
        {
            var mail = settings();
            return mail is not null && HasServer(mail) && (string.IsNullOrWhiteSpace(mail.Username) || hasPassword());
        }
    }

    public async Task SendAsync(BrokerMail mail, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(mail);
        var options = settings();
        if (options is null || !HasServer(options))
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
            // Throws, without sending anything, when the password was saved for a different server or username.
            var password = passwordFor(options);
            await client.AuthenticateAsync(options.Username, password, cancellationToken);
        }

        await client.SendAsync(new SmtpSendRequest(message), cancellationToken);
        await client.DisconnectAsync(quit: true, cancellationToken);
    }

    /// <summary>Whether the policy names a server and a usable sender address.</summary>
    public static bool HasServer(MailPolicy mail) =>
        !string.IsNullOrWhiteSpace(mail.Host) && mail.From is not null && MailboxAddress.TryParse(mail.From, out _);
}
