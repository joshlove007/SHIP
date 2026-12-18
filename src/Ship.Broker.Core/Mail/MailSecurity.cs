using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Mail;

/// <summary>How the broker secures its connection to the mail server (<see cref="MailPolicy.Security"/>).</summary>
public enum MailSecurity
{
    /// <summary>Plain connection upgraded with STARTTLS (usually port 587). Fails if the server doesn't offer it.</summary>
    [Display(Name = "STARTTLS", Description = "Usually port 587. Refuses servers that don't offer it.")]
    StartTls,

    /// <summary>TLS from the first byte (usually port 465).</summary>
    [Display(Name = "TLS from the start", Description = "Usually port 465.")]
    SslOnConnect,

    /// <summary>No encryption at all. Only used when policy.json says so explicitly.</summary>
    [Display(Name = "None (not encrypted)", Description = "Usually port 25. Only for a relay on a network you trust.")]
    None,
}
