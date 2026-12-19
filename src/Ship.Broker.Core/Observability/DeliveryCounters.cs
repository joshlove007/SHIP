namespace Ship.Broker.Core.Observability;

/// <summary>What the broker sent since it started (for the portal's metrics): emails and push messages, and whether they went out.</summary>
public sealed class DeliveryCounters
{
    private long _mailSent;
    private long _mailFailed;
    private long _pushSent;
    private long _pushFailed;

    public long MailSent => Interlocked.Read(ref _mailSent);

    public long MailFailed => Interlocked.Read(ref _mailFailed);

    public long PushSent => Interlocked.Read(ref _pushSent);

    public long PushFailed => Interlocked.Read(ref _pushFailed);

    public void Mail(bool sent) => Interlocked.Increment(ref sent ? ref _mailSent : ref _mailFailed);

    public void Push(bool sent) => Interlocked.Increment(ref sent ? ref _pushSent : ref _pushFailed);
}
