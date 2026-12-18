using Microsoft.Extensions.Configuration;

namespace Ship.Broker.Core.Settings;

/// <summary>Configuration data for the broker policy that can be swapped in one step, which notifies every reader.</summary>
internal sealed class PolicyConfigurationProvider : ConfigurationProvider
{
    public void Replace(Dictionary<string, string?> data)
    {
        Data = data;
        OnReload();
    }
}
