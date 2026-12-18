namespace Ship.Broker.Core;

/// <summary>Sends mail from the broker (one-time codes, verification links). Only the broker ever sends.</summary>
public interface IBrokerMailer
{
    bool IsConfigured { get; }

    Task SendAsync(BrokerMail mail, CancellationToken cancellationToken);
}

/// <summary>A message to one recipient. Bodies may contain one-time codes, so this type never prints them.</summary>
public sealed record BrokerMail(string To, string Subject, string TextBody, string? HtmlBody = null)
{
    public override string ToString() => $"{nameof(BrokerMail)} {{ To = {To}, Subject = {Subject} }}";
}

/// <summary>Used until mail is configured: features that need mail must check <see cref="IsConfigured"/> and say so.</summary>
public sealed class UnconfiguredMailer : IBrokerMailer
{
    public bool IsConfigured => false;

    public Task SendAsync(BrokerMail mail, CancellationToken cancellationToken) =>
        throw new InvalidOperationException("Mail isn't configured on the broker.");
}