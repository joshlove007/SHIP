using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core;
using Ship.Broker.Core.Registration;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>The broker's real decision logic, wired exactly as the Windows service wires it, over a fake directory.</summary>
internal static class TestBroker
{
    /// <param name="policy">Broker policy settings, like policy.json on a DC, e.g. ["Registration:Enabled"] = "true".</param>
    public static IBrokerRequestHandler Create(
        IAccountDirectory directory,
        TimeProvider timeProvider,
        TimeSpan? minimumFailureDuration = null,
        IDictionary<string, string?>? policy = null,
        Action<IServiceCollection>? services = null)
    {
        var collection = new ServiceCollection();
        collection.AddSingleton(timeProvider);
        collection.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
        collection.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        collection.AddSingleton(directory);
        // The fake also stands in for each feature's directory interface (IRecoveryDirectory, ...).
        foreach (var contract in directory.GetType().GetInterfaces().Where(type => type != typeof(IAccountDirectory)))
        {
            collection.AddSingleton(contract, directory);
        }

        // Feature tests register their fake directory interfaces (and a fake mailer) here.
        services?.Invoke(collection);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(policy ?? new Dictionary<string, string?>()).Build();
        collection.AddShipBrokerCore(configuration, options => options.MinimumFailureDuration = minimumFailureDuration ?? TimeSpan.Zero);
        return collection.BuildServiceProvider().GetRequiredService<IBrokerRequestHandler>();
    }
}