using Ship.Broker.Core.Mail;

namespace Ship.Broker;

/// <summary>The SMTP password in its DPAPI file (<see cref="MailPassword"/>), with the fingerprint of the server it's for.</summary>
internal sealed class MailPasswordFile(string path) : IMailPasswordStore
{
    public MailPasswordFile()
        : this(MailPassword.DefaultPath)
    {
    }

    public bool Exists => MailPassword.Exists(path);

    public string? Endpoint => MailPassword.ReadEndpoint(path);

    public void Save(string password, string endpoint) => MailPassword.Save(path, password, endpoint);

    public string? Load() => MailPassword.Load(path);

    public void Delete() => MailPassword.Delete(path);
}