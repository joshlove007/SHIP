namespace Ship.Broker;

/// <summary>How the broker secures its connection to the mail server (<see cref="MailPolicy.Security"/>).</summary>
internal enum MailSecurity
{
    /// <summary>Plain connection upgraded with STARTTLS (usually port 587). Fails if the server doesn't offer it.</summary>
    StartTls,

    /// <summary>TLS from the first byte (usually port 465).</summary>
    SslOnConnect,

    /// <summary>No encryption at all. Only used when policy.json says so explicitly.</summary>
    None,
}
