namespace Ship.Portal.Broker;

public sealed class BrokerChannelOptions
{
    public const string SectionName = "Ship:Broker";

    /// <summary>
    /// TLS port the broker connects to. Keep it reachable from the domain controller only (LAN), never through the
    /// public reverse proxy. 0 turns the channel listener off.
    /// </summary>
    public int ChannelPort { get; set; } = 8443;

    /// <summary>
    /// The address the broker should use to reach this port, as seen from the domain controller, for example
    /// <c>wss://192.168.0.113:21444/broker/channel</c>. Pre-fills the setup page.
    /// </summary>
    public string? AdvertisedUrl { get; set; }
}
