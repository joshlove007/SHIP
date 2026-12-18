namespace Ship.Broker.Core;

/// <summary>Used until mail is configured: features that need mail must check <see cref="IsConfigured"/> and say so.</summary>
public sealed class UnconfiguredMailer : IBrokerMailer
{
    public bool IsConfigured => false;

    public Task SendAsync(BrokerMail mail, CancellationToken cancellationToken) =>
        throw new InvalidOperationException("Mail isn't configured on the broker.");
}
