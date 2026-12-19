using System.Threading.Channels;
using Microsoft.Extensions.Logging;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Security notices waiting for <see cref="NotificationWorker"/> to send them, so a request never waits on the mail server.
/// It holds at most <see cref="Capacity"/>; past that a notice is dropped and logged rather than the request held up.
/// </summary>
public sealed partial class NotificationOutbox(ILogger<NotificationOutbox> logger)
{
    public const int Capacity = 1000;

    private readonly Channel<SecurityNotice> _notices = System.Threading.Channels.Channel.CreateBounded<SecurityNotice>(
        new BoundedChannelOptions(Capacity) { FullMode = BoundedChannelFullMode.Wait, SingleReader = false, SingleWriter = false });

    internal ChannelReader<SecurityNotice> Reader => _notices.Reader;

    /// <summary>Queues <paramref name="notice"/>; false (and logged) when the queue is full.</summary>
    public bool TryEnqueue(SecurityNotice notice)
    {
        ArgumentNullException.ThrowIfNull(notice);
        if (_notices.Writer.TryWrite(notice))
        {
            return true;
        }

        LogDropped(logger, notice.Kind, notice.SamAccountName, Capacity);
        return false;
    }

    [LoggerMessage(EventId = 6203, Level = LogLevel.Warning, Message = "A security notice ({Kind}) for {Account} was dropped: {Capacity} notices are already waiting (is mail working?).")]
    private static partial void LogDropped(ILogger logger, SecurityEvent kind, string account, int capacity);
}
