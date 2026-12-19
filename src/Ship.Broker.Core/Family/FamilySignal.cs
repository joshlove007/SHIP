using System.Threading.Channels;

namespace Ship.Broker.Core.Family;

/// <summary>Lets a family change ask the scheduler to look at kids right away (bedtime after an extension or unpause) rather than at its next minute.</summary>
public sealed class FamilySignal
{
    private readonly Channel<bool> _channel = System.Threading.Channels.Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    public void Nudge() => _channel.Writer.TryWrite(true);

    public ChannelReader<bool> Reader => _channel.Reader;
}
