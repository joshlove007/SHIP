using Microsoft.Extensions.Logging.Abstractions;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Tests.Channel;

public class BrokerHubTests
{
    private static readonly BrokerHello Hello = new(ChannelProtocol.Version, "1.2.3", "WIN25VM01", "local.josh-nas.com");

    private readonly BrokerHub _hub = new(TimeProvider.System, NullLogger<BrokerHub>.Instance);

    private static BrokerChannelClient Broker(IBrokerRequestHandler handler) =>
        new(handler, new ReplayGuard(TimeProvider.System), NullLogger<BrokerChannelClient>.Instance);

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (var i = 0; i < 200 && !condition(); i++)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        Assert.True(condition());
    }

    [Fact]
    public async Task Requests_reach_the_broker_and_answers_come_back()
    {
        var (server, client) = WebSocketPair.Create();
        var ct = TestContext.Current.CancellationToken;
        var hubTask = _hub.RunConnectionAsync(server, ct);
        var brokerTask = Broker(new PingHandler()).RunSessionAsync(client, Hello, ct);
        await WaitUntilAsync(() => _hub.Status.IsConnected);

        var responses = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => _hub.SendAsync(BrokerOperations.Ping, null, ct)));

        Assert.All(responses, response => Assert.True(response.Success));
        Assert.NotNull(responses[0].PayloadAs<PingResult>());
        Assert.Equal("WIN25VM01", _hub.Status.Hello?.MachineName);

        client.Abort();
        await Task.WhenAll(hubTask, brokerTask.ContinueWith(_ => { }, TaskScheduler.Default));
        Assert.False(_hub.Status.IsConnected);
    }

    [Fact]
    public async Task A_broker_unpaired_while_its_hello_is_on_the_way_doesnt_become_the_session()
    {
        // The certificate passed when the connection arrived; then an admin unpaired, and the same broker enrolled again,
        // before its hello came in. Only a connection made after the unpair may become the session.
        var (server, client) = WebSocketPair.Create();
        var ct = TestContext.Current.CancellationToken;
        var hubTask = _hub.RunConnectionAsync(server, ct, () => true);
        _hub.Disconnect();
        var brokerTask = Broker(new PingHandler()).RunSessionAsync(client, Hello, ct);

        await hubTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

        Assert.False(_hub.Status.IsConnected);
        await brokerTask.ContinueWith(_ => { }, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    [Fact]
    public async Task A_broker_no_longer_trusted_when_its_hello_arrives_doesnt_become_the_session()
    {
        var (server, client) = WebSocketPair.Create();
        var ct = TestContext.Current.CancellationToken;
        var hubTask = _hub.RunConnectionAsync(server, ct, () => false);
        var brokerTask = Broker(new PingHandler()).RunSessionAsync(client, Hello, ct);

        await hubTask.WaitAsync(TimeSpan.FromSeconds(10), ct);

        Assert.False(_hub.Status.IsConnected);
        await brokerTask.ContinueWith(_ => { }, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    [Fact]
    public async Task Waiting_requests_fail_when_the_broker_disconnects()
    {
        var (server, client) = WebSocketPair.Create();
        var ct = TestContext.Current.CancellationToken;
        var hubTask = _hub.RunConnectionAsync(server, ct);
        var brokerTask = Broker(new NeverAnswers()).RunSessionAsync(client, Hello, ct);
        await WaitUntilAsync(() => _hub.Status.IsConnected);

        var pending = _hub.SendAsync(BrokerOperations.Ping, null, ct);
        await Task.Delay(50, ct);
        client.Abort();

        await Assert.ThrowsAsync<BrokerUnavailableException>(() => pending);
        await hubTask;

        // The broker's session must end too (so its service can reconnect), even though the handler never finished.
        await brokerTask.ContinueWith(_ => { }, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    [Fact]
    public async Task A_saturated_broker_refuses_extra_requests_and_still_notices_a_disconnect()
    {
        var (server, client) = WebSocketPair.Create();
        var ct = TestContext.Current.CancellationToken;
        var hubTask = _hub.RunConnectionAsync(server, ct);
        var brokerTask = Broker(new NeverAnswers()).RunSessionAsync(client, Hello, ct);
        await WaitUntilAsync(() => _hub.Status.IsConnected);

        var stuck = Enumerable.Range(0, 16).Select(_ => _hub.SendAsync(BrokerOperations.Ping, null, ct)).ToList();
        await Task.Delay(200, ct);
        var refused = await _hub.SendAsync(BrokerOperations.Ping, null, ct);

        Assert.False(refused.Success);
        Assert.Equal(BrokerErrorCodes.Busy, refused.ErrorCode);

        client.Abort();
        await hubTask;
        await Task.WhenAll(stuck.Select(task => task.ContinueWith(_ => { }, TaskScheduler.Default)));
        await brokerTask.ContinueWith(_ => { }, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    [Fact]
    public async Task A_portal_that_never_reads_answers_gets_disconnected_instead_of_filling_memory()
    {
        var (server, client) = WebSocketPair.Create(serverReceiveBuffer: 2048);
        var ct = TestContext.Current.CancellationToken;
        var brokerTask = Broker(new NeverAnswers()).RunSessionAsync(client, Hello, ct);
        using var portal = new ChannelConnection(server);

        for (var i = 0; i < 500 && !brokerTask.IsCompleted; i++)
        {
            var now = DateTimeOffset.UtcNow;
            var request = new BrokerRequest(Guid.NewGuid(), BrokerOperations.Ping, now, now.AddSeconds(30));
            try
            {
                await portal.SendAsync(new ChannelMessage { Type = ChannelMessageType.Request, Request = request }, ct);
            }
            catch (System.Net.WebSockets.WebSocketException)
            {
                break;
            }
        }

        await brokerTask.ContinueWith(_ => { }, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    [Fact]
    public async Task A_broker_speaking_another_protocol_version_is_turned_away()
    {
        var (server, client) = WebSocketPair.Create();
        var ct = TestContext.Current.CancellationToken;
        var hubTask = _hub.RunConnectionAsync(server, ct);

        await Broker(new PingHandler()).RunSessionAsync(client, Hello with { ProtocolVersion = 99 }, ct);
        await hubTask;

        Assert.False(_hub.Status.IsConnected);
    }

    [Fact]
    public async Task Sending_without_a_broker_reports_it_unavailable()
    {
        await Assert.ThrowsAsync<BrokerUnavailableException>(() => _hub.SendAsync(BrokerOperations.Ping, null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_failure_the_handler_logged_itself_is_answered_but_not_logged_again()
    {
        var (server, client) = WebSocketPair.Create();
        var ct = TestContext.Current.CancellationToken;
        var logger = new Microsoft.Extensions.Logging.Testing.FakeLogger<BrokerChannelClient>();
        var hubTask = _hub.RunConnectionAsync(server, ct);
        var brokerTask = new BrokerChannelClient(new LoggedItsFailure(), new ReplayGuard(TimeProvider.System), logger).RunSessionAsync(client, Hello, ct);
        await WaitUntilAsync(() => _hub.Status.IsConnected);

        var response = await _hub.SendAsync(BrokerOperations.Ping, null, ct);

        Assert.Equal(BrokerErrorCodes.BrokerError, response.ErrorCode);
        Assert.DoesNotContain(logger.Collector.GetSnapshot(), record => record.Id.Id == 2006);
        client.Abort();
        await Task.WhenAll(hubTask, brokerTask.ContinueWith(_ => { }, TaskScheduler.Default));
    }

    private sealed class LoggedItsFailure : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            var failure = new InvalidOperationException("Already in the event log.");
            BrokerRequestFailure.MarkLogged(failure);
            throw failure;
        }
    }

    private sealed class PingHandler : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(BrokerResponse.Ok(request.Id, new PingResult(DateTimeOffset.UtcNow)));
    }

    private sealed class NeverAnswers : IBrokerRequestHandler
    {
        public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException();
        }
    }
}
