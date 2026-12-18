using Ship.Broker.Core.Mail;

namespace Ship.Tests.Broker;

/// <summary>The SMTP password kept in memory, standing in for the DPAPI file the broker uses on a DC.</summary>
internal sealed class FakeMailPasswordStore : IMailPasswordStore
{
    public string? Password { get; private set; }

    public string? Endpoint { get; private set; }

    public bool Exists => Password is not null;

    public void Save(string password, string endpoint) => (Password, Endpoint) = (password, endpoint);

    public string? Load() => Password;

    public void Delete() => (Password, Endpoint) = (null, null);
}