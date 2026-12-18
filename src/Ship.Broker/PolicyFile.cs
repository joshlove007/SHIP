using Ship.Broker.Core;

namespace Ship.Broker;

/// <summary>The broker policy file, <c>policy.json</c>, in the locked-down settings folder next to broker.json.</summary>
internal static class PolicyFile
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, BrokerPolicy.FileName);

    /// <summary>
    /// Reads the file. It's optional: without it every feature keeps its defaults, and the optional ones stay off. A file
    /// that is there but can't be read is reported as the error, and every feature that reads the policy refuses until
    /// it's fixed (rather than falling back to the defaults, which could be more permissive than what the admin wrote).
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
            // Not the defaults: a broken file must not quietly bring back settings the admin had tightened.
            return (BrokerPolicy.Unreadable(exception.Message), exception.Message);
        }
    }
}
