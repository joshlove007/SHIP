using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// The <c>Mail</c> section of the broker policy (<c>policy.json</c> on the DC): the SMTP server the broker sends one-time
/// codes and notices through. The SMTP password is not in there: the host stores it encrypted (see
/// <see cref="Password"/>).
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
[SettingsSection("Mail", Description = "The mail server the broker sends one-time codes and notices through.", Order = 90)]
public sealed class MailPolicy
{
    public const string SectionName = "Mail";

    /// <summary>The SMTP server, by the name on its certificate. Default: none (mail is off until it's set).</summary>
    [Display(Name = "Server", Description = "The SMTP server, by the name on its certificate, for example mail.example.com.", GroupName = "Server", Order = 10)]
    [MaxLength(253)]
    [RegularExpression(@"^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$", ErrorMessage = "Enter a server name, for example mail.example.com.")]
    public string? Host { get; set; }

    /// <summary>The SMTP port. Default: 587 for <see cref="MailSecurity.StartTls"/>, 465 for <see cref="MailSecurity.SslOnConnect"/> and 25 for <see cref="MailSecurity.None"/>.</summary>
    [Display(Name = "Port", Description = "Leave it empty for the usual port: 587 with STARTTLS, 465 with TLS from the start, 25 without encryption.", GroupName = "Server", Order = 20)]
    [Range(1, 65535)]
    public int? Port { get; set; }

    /// <summary>How the connection is secured. Default: <see cref="MailSecurity.StartTls"/>.</summary>
    [Display(Name = "Encryption", Description = "The server's certificate is always checked.", GroupName = "Server", Order = 30)]
    public MailSecurity Security { get; set; } = MailSecurity.StartTls;

    /// <summary>The sender address. Default: none (mail is off until it's set).</summary>
    [Display(Name = "Sender address", Description = "The address messages come from, for example ship@example.com.", GroupName = "Sender", Order = 40)]
    [MaxLength(320)]
    [EmailAddress(ErrorMessage = "Enter an email address, for example ship@example.com.")]
    public string? From { get; set; }

    /// <summary>The sender's display name. Default: the name in <see cref="From"/>, or SHIP.</summary>
    [Display(Name = "Sender name", Description = "The name people see the messages come from. Leave it empty for SHIP.", GroupName = "Sender", Order = 50)]
    [MaxLength(100)]
    public string? FromName { get; set; }

    /// <summary>The SMTP sign-in. Default: none, for a relay that doesn't need one.</summary>
    [Display(Name = "Username", Description = "The SMTP sign-in. Leave it empty for a relay that doesn't need one.", GroupName = "Sign-in", Order = 60)]
    [MaxLength(320)]
    public string? Username { get; set; }

    /// <summary>
    /// The SMTP password, write-only. It's never in policy.json: the broker keeps it encrypted in its own file (readable only
    /// by SYSTEM and Administrators), so this property only describes the setting and is always null.
    /// </summary>
    [Display(Name = "Password", Description = "The password for the username above. It's stored encrypted on the domain controller and can't be read back.", GroupName = "Sign-in", Order = 70)]
    [SettingEditor(SettingEditor.Secret)]
    public string? Password { get; }

    public int EffectivePort => Port is > 0 and <= 65535 ? Port.Value : Security switch
    {
        MailSecurity.SslOnConnect => 465,
        MailSecurity.None => 25,
        _ => 587,
    };
}
