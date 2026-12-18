using Ship.Broker.Core.Mail;

namespace Ship.Tests.Broker;

/// <summary>The SMTP password kept in memory, standing in for the DPAPI file the broker uses on a DC.</summary>
internal sealed class FakeMailPasswordStore : IMailPasswordStore
{
    private MailPasswordSnapshot? _stored;

    public string? Password => _stored?.Password;

    public string? Endpoint => _stored?.Endpoint;

    /// <summary>When set, saving fails like a disk or permissions error would, leaving the old password.</summary>
    public bool FailSaves { get; set; }

    public bool Exists => _stored is not null;

    public void Save(string password, string endpoint) =>
        _stored = FailSaves ? throw new IOException("The disk is full.") : new MailPasswordSnapshot(password, endpoint);

    public MailPasswordSnapshot? Load() => _stored;

    public void Delete() => _stored = null;
}