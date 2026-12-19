namespace Ship.Broker.Core.Observability;

/// <summary>The host's mailer, counting what went out and what didn't (<see cref="DeliveryCounters"/>). Cancelled sends aren't counted.</summary>
internal sealed class CountingMailer(IBrokerMailer inner, DeliveryCounters counters) : IBrokerMailer
{
    public bool IsConfigured => inner.IsConfigured;

    public async Task SendAsync(BrokerMail mail, CancellationToken cancellationToken)
    {
        try
        {
            await inner.SendAsync(mail, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            counters.Mail(sent: false);
            throw;
        }

        counters.Mail(sent: true);
    }
}
