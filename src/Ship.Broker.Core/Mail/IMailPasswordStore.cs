namespace Ship.Broker.Core.Mail;

/// <summary>
/// Where the host keeps the SMTP password, together with the fingerprint of the mail server it was entered for (see
/// <see cref="MailCredentials.Endpoint"/>). The two are stored and read as one unit, so a check of the server and the
/// password it releases always come from the same save.
/// </summary>
public interface IMailPasswordStore
{
    bool Exists { get; }

    /// <summary>Replaces the password and its server in one step.</summary>
    void Save(string password, string endpoint);

    /// <summary>The password and the server it's for, from one read; null when none is stored.</summary>
    MailPasswordSnapshot? Load();

    void Delete();
}

/// <summary>A stored SMTP password and the fingerprint of the server it was saved for (null for one saved before that existed).</summary>
public sealed record MailPasswordSnapshot(string Password, string? Endpoint)
{
    public override string ToString() => $"{nameof(MailPasswordSnapshot)} {{ Endpoint = {Endpoint} }}";
}