using Microsoft.Extensions.Configuration;

namespace Ship.Broker.Core.Settings;

/// <summary>Configuration data for the broker policy that can be swapped in one step, which notifies every reader.</summary>
internal sealed class PolicyConfigurationProvider : ConfigurationProvider
{
    public void Replace(Dictionary<string, string?> data)
    {
        Data = data;
        try
        {
            OnReload();
        }
        catch (AggregateException ex) when (ex.Flatten().InnerExceptions.All(inner => inner is InvalidOperationException or FormatException))
        {
            // Every reader was notified. Options monitors re-read their section right away, and one whose section can't be
            // read (kept from startup, see BrokerPolicyDocument) throws here; it throws again, naming the setting, when a
            // request reads it, which is where that is reported.
        }
    }
}