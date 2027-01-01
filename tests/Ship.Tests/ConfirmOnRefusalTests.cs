using Microsoft.Extensions.Logging.Abstractions;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;

namespace Ship.Tests;

/// <summary>A save the broker refused for want of a confirm carries on by itself once the person confirms.</summary>
public class ConfirmOnRefusalTests
{
    private sealed class RefusesOnce : IBrokerRequestHandler
    {
        public int Requests { get; private set; }

        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(++Requests == 1
                ? BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Confirm it's you.")
                : BrokerResponse.Ok(request.Id, new AuthenticatorStepUpResult(DateTimeOffset.UnixEpoch)));
    }

    private static async Task<(BrokerResult<AuthenticatorStepUpResult> Result, int Requests, int Asked)> SaveAsync(InlineConfirmResult answer)
    {
        var broker = new RefusesOnce();
        var hub = new BrokerHub(TimeProvider.System, NullLogger<BrokerHub>.Instance);
        hub.AttachLocal(broker, new BrokerHello(ChannelProtocol.Version, "1.0.0", "DC1", "example.com"));
        var asked = 0;
        var circuit = new ConfirmOnRefusal { Ask = () => { asked++; return Task.FromResult(answer); } };
        using var entered = circuit.Enter();

        var result = await new BrokerClient(hub, null!, null!).CallAsync<AuthenticatorStepUpResult>("admin.test", null, TestContext.Current.CancellationToken);

        return (result, broker.Requests, asked);
    }

    [Fact]
    public async Task After_a_confirm_the_same_request_is_sent_again()
    {
        var (result, requests, asked) = await SaveAsync(InlineConfirmResult.Confirmed);

        Assert.NotNull(result.Value);
        Assert.Equal((2, 1), (requests, asked));
    }

    [Fact]
    public async Task A_cancelled_confirm_sends_nothing_more_and_says_nothing_changed()
    {
        var (result, requests, _) = await SaveAsync(InlineConfirmResult.Cancelled);

        Assert.Equal(ConfirmOnRefusal.Cancelled, result.ErrorCode);
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task Where_nothing_can_be_confirmed_the_refusal_stands()
    {
        var (result, requests, _) = await SaveAsync(InlineConfirmResult.Unavailable);

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, result.ErrorCode);
        Assert.Equal(1, requests);
    }
}
