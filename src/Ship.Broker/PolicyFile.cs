using Ship.Broker.Core;

namespace Ship.Broker;

/// <summary>The broker policy file, <c>policy.json</c>, in the locked-down settings folder next to broker.json.</summary>
internal static class PolicyFile
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, BrokerPolicy.FileName);

    /// <summary>
    /// Reads the file. It's optional: without it every feature keeps its defaults, and the optional ones stay off. A file
    /// that isn't valid JSON also leaves the defaults in place (rather than stopping the service) and is reported as the error.
    /// </summary>
    public static (IConfiguration Policy, string? Error) Load()
    {
        try
        {
            return File.Exists(DefaultPath)
                ? (BrokerPolicy.Parse(File.ReadAllText(DefaultPath)), null)
                : (new ConfigurationBuilder().Build(), null);
        }
        catch (FormatException exception)
        {
            return (new ConfigurationBuilder().Build(), exception.Message);
        }
    }
}
