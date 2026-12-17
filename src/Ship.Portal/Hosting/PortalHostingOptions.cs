using System.Net;

namespace Ship.Portal.Hosting;

public sealed class PortalHostingOptions
{
    public const string SectionName = "Ship:Hosting";

    /// <summary>
    /// Origins allowed to show SHIP in a frame, for example an Organizr tab: <c>https://homepage.example.com</c>.
    /// Empty means SHIP can only be framed by itself.
    /// </summary>
    public IList<string> FrameAncestors { get; } = [];

    /// <summary>
    /// Networks whose X-Forwarded-For / X-Forwarded-Proto headers are trusted (the reverse proxy).
    /// Defaults to loopback and the private ranges Docker and home networks use.
    /// </summary>
    public IList<string> TrustedProxyNetworks { get; } = [];

    /// <summary>Plain HTTP port for the website, behind the reverse proxy.</summary>
    public int HttpPort { get; set; } = 8080;

    /// <summary>Where SHIP keeps its state. <c>/config</c> in the container image.</summary>
    public string? DataPath { get; set; }

    internal string GetDataPath(string contentRoot) =>
        string.IsNullOrWhiteSpace(DataPath) ? Path.Combine(contentRoot, "App_Data") : DataPath;

    internal static readonly string[] DefaultTrustedProxyNetworks =
    [
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ];

    internal IEnumerable<IPNetwork> GetTrustedProxyNetworks() =>
        (TrustedProxyNetworks.Count > 0 ? TrustedProxyNetworks : DefaultTrustedProxyNetworks).Select(IPNetwork.Parse);
}
