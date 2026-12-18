namespace Ship.Broker.Core;

/// <summary>Sends mail from the broker (one-time codes, notices). Only the broker ever sends.</summary>
public interface IBrokerMailer
{
    bool IsConfigured { get; }

    Task SendAsync(BrokerMail mail, CancellationToken cancellationToken);
}
