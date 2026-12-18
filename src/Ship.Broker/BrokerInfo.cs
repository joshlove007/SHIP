using System.Net.NetworkInformation;
using System.Reflection;
using Ship.Channel;

namespace Ship.Broker;

internal static class BrokerInfo
{
    public static BrokerHello CreateHello()
    {
        var version = typeof(BrokerInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
        var domain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
        return new BrokerHello(ChannelProtocol.Version, version, Environment.MachineName, string.IsNullOrEmpty(domain) ? null : domain);
    }
}