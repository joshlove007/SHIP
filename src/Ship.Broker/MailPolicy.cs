using MimeKit;

namespace Ship.Broker;

/// <summary>
/// The <c>Mail</c> section of the broker policy (<c>policy.json</c> on the DC): the SMTP server the broker sends one-time
/// codes and notices through. The SMTP password is not in there; see <see cref="MailPassword"/>.
/// </summary>
/// <example>
/// <code>
/// "Mail": {
///   "Host": "mail.example.com",
///   "Port": 587,
///   "Security": "StartTls",
///   "From": "ship@example.com",
///   "FromName": "SHIP",
///   "Username": "ship@example.com"
/// }
/// </code>
/// </example>
internal sealed class MailPolicy
{
    public const string SectionName = "Mail";

    /// <summary>The SMTP server, by the name on its certificate. Default: none (mail is off until it's set).</summary>
    public string? Host { get; set; }

    /// <summary>The SMTP port. Default: 587 for <see cref="MailSecurity.StartTls"/>, 465 for <see cref="MailSecurity.SslOnConnect"/> and 25 for <see cref="MailSecurity.None"/>.</summary>
    public int? Port { get; set; }

    /// <summary>How the connection is secured. Default: <see cref="MailSecurity.StartTls"/>.</summary>
    public MailSecurity Security { get; set; } = MailSecurity.StartTls;

    /// <summary>The sender address. Default: none (mail is off until it's set).</summary>
    public string? From { get; set; }

    /// <summary>The sender's display name. Default: the name in <see cref="From"/>, or SHIP.</summary>
    public string? FromName { get; set; }

    /// <summary>The SMTP sign-in. Default: none, for a relay that doesn't need one.</summary>
    public string? Username { get; set; }

    public int EffectivePort => Port is > 0 and <= 65535 ? Port.Value : Security switch
    {
        MailSecurity.SslOnConnect => 465,
        MailSecurity.None => 25,
        _ => 587,
    };

    public bool HasServer => !string.IsNullOrWhiteSpace(Host) && From is not null && MailboxAddress.TryParse(From, out _);
}
