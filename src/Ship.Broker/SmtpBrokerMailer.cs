using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;
using Ship.Broker.Core;

namespace Ship.Broker;

/// <summary>Sends the broker's mail over SMTP. The server's certificate is validated normally; there is no way to turn that off.</summary>
internal sealed class SmtpBrokerMailer(IOptions<MailPolicy> settings, string passwordPath) : IBrokerMailer
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public SmtpBrokerMailer(IOptions<MailPolicy> settings)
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
