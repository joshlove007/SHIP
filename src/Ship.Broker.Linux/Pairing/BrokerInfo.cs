using System.Reflection;
using Ship.Channel;

namespace Ship.Broker.Linux.Pairing;

internal static class BrokerInfo
{
    public static string Version { get; } =
        typeof(BrokerInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    /// <summary>
    /// What the broker says about itself when it connects. The portal shows the name as the directory it's paired with, so it's
    /// the directory server's name when the broker knows it (as in direct LDAP mode), else this machine's.
    /// </summary>
    public static BrokerHello CreateHello(string? directoryServer, string? dnsDomain, bool noObjectGuid = false) =>
        new(ChannelProtocol.Version, Version, string.IsNullOrWhiteSpace(directoryServer) ? Environment.MachineName : directoryServer, string.IsNullOrEmpty(dnsDomain) ? null : dnsDomain, noObjectGuid);
}
