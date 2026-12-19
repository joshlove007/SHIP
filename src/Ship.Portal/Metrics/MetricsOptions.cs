namespace Ship.Portal.Metrics;

/// <summary>
/// <c>Ship:Metrics</c>: the Prometheus endpoint <c>/metrics</c>. Off by default, and even when turned on it stays off unless
/// it's protected by a bearer token, a list of networks, or both.
/// </summary>
public sealed class MetricsOptions
{
    public const string SectionName = "Ship:Metrics";

    /// <summary>The Docker secret read when <see cref="TokenFile"/> isn't set and the file exists.</summary>
    public const string DefaultTokenFile = "/run/secrets/ship_metrics_token";

    /// <summary>Serves <c>/metrics</c>. Default: off.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// A file holding the bearer token Prometheus must send (<c>Authorization: Bearer ...</c>), for example a Docker secret.
    /// At least 16 characters of letters, digits and <c>-._~+/=</c>. Default: <see cref="DefaultTokenFile"/> when it exists.
    /// </summary>
    public string? TokenFile { get; set; }

    /// <summary>
    /// Addresses or ranges (<c>172.18.0.5/32</c>) whose direct requests may read <c>/metrics</c>: name the Prometheus host
    /// itself, never a whole Docker network, whose gateway can stand in for outside clients. Requests that came through a
    /// reverse proxy (any forwarding header) never count as from these networks. Default: none.
    /// </summary>
    public IList<string> AllowedNetworks { get; } = [];
}
