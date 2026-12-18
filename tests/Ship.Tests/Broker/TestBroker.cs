using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>The broker's real decision logic, wired exactly as the Windows service wires it, over a fake directory.</summary>
internal static class TestBroker
{
    public static IBrokerRequestHandler Create(IAccountDirectory directory, TimeProvider timeProvider, TimeSpan? minimumFailureDuration = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(timeProvider);
        services.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
        services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        services.AddSingleton(directory);
        services.AddShipBrokerCore(options => options.MinimumFailureDuration = minimumFailureDuration ?? TimeSpan.Zero);
        return services.BuildServiceProvider().GetRequiredService<IBrokerRequestHandler>();
    }
}