using System.Net.WebSockets;
using Ship.Channel;

namespace Ship.Tests.Channel;

public class ChannelConnectionTests
{
    [Fact]
    public async Task Sends_after_the_connection_is_disposed_fail_as_a_closed_connection()
    {
        var (server, client) = WebSocketPair.Create();
        using var other = client;
        var connection = new ChannelConnection(server);
        var message = new ChannelMessage { Type = ChannelMessageType.Hello, Hello = new BrokerHello(ChannelProtocol.Version, "1", "DC1", null) };

        connection.Dispose();
        connection.Dispose();

        await Assert.ThrowsAsync<WebSocketException>(() => connection.SendAsync(message, TestContext.Current.CancellationToken));
    }
}
