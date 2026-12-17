using System.Net.NetworkInformation;
using System.Reflection;
using Ship.Channel;

namespace Ship.Broker;

/// <summary>Dispatches portal requests to the broker's operations.</summary>
internal sealed class BrokerRequestHandler(TimeProvider timeProvider) : IBrokerRequestHandler
{
    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(request.Operation switch
        {
            BrokerOperations.Ping => BrokerResponse.Ok(request.Id, new PingResult(timeProvider.GetUtcNow())),
            _ => BrokerResponse.Fail(request.Id, BrokerErrorCodes.UnknownOperation, $"This broker doesn't support '{request.Operation}'. Update the broker."),
        });

    public static BrokerHello CreateHello()
    {
        var version = typeof(BrokerRequestHandler).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
        var domain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
        return new BrokerHello(ChannelProtocol.Version, version, Environment.MachineName, string.IsNullOrEmpty(domain) ? null : domain);
    }
}
