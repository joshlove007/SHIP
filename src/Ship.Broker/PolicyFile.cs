using Ship.Broker.Core;

namespace Ship.Broker;

/// <summary>The broker policy file, <c>policy.json</c>, in the locked-down settings folder next to broker.json.</summary>
internal static class PolicyFile
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, BrokerPolicy.FileName);

    /// <summary>Reads the file. It's optional: without it every feature keeps its defaults, and the optional ones stay off.</summary>
    public static IConfiguration Load() =>
        new ConfigurationBuilder().AddJsonFile(DefaultPath, optional: true, reloadOnChange: false).Build();
}
