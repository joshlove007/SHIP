using Microsoft.AspNetCore.Components.Server.Circuits;
using Ship.Portal.Hosting;

namespace Ship.Portal.Auth;

/// <summary>
/// The browser's address (after the trusted proxy's X-Forwarded-For) for the current request or circuit, used to key
/// per-client limits and sent to the broker with admin requests (<c>Admin:AllowedNetworks</c>). Pages reached by in-app
/// navigation have no HttpContext of their own, so the address is captured when the circuit's connection comes up (again
/// on every reconnect) and kept for the life of the circuit.
/// </summary>
internal sealed class ClientAddress(IHttpContextAccessor accessor, ProxyTrust trust)
{
    private string? _captured;
    private string? _verified;
    private string? _privateClient;
    private bool _verifiedCaptured;
    private int _connections;

    public string? Value => _captured ?? Current();

    /// <summary>
    /// The address only when SHIP can vouch for it, for deciding who may use the admin console (<see cref="ProxyTrust.Verify"/>):
    /// null without an explicit TrustedProxyNetworks, or when the address could have come from a forwarded header SHIP doesn't
    /// trust.
    /// </summary>
    public string? Verified => _verifiedCaptured ? _verified : trust.Verify(accessor.HttpContext);

    /// <summary>
    /// The address when it's a private (home network) one SHIP can vouch for (<see cref="ProxyTrust.PrivateClient"/>), as of
    /// this request or the circuit's latest connection (a reconnect from elsewhere changes it); null otherwise. Setup scans
    /// only this address's network for domain controllers.
    /// </summary>
    public string? PrivateClient => _verifiedCaptured ? _privateClient : trust.PrivateClient(accessor.HttpContext)?.ToString();

    /// <summary>Whether TrustedProxyNetworks was set explicitly; without it <see cref="Verified"/> is always null.</summary>
    public bool ProxiesConfigured => trust.IsExplicit;

    internal void Capture()
    {
        _captured = Current() ?? _captured;
        // Every connection decides afresh: one without a request to read can't vouch for the address the last one had.
        _verified = trust.Verify(accessor.HttpContext);
        _privateClient = trust.PrivateClient(accessor.HttpContext)?.ToString();
        _verifiedCaptured = true;

        if (++_connections > 1)
        {
            Reconnected?.Invoke();
        }
    }

    /// <summary>
    /// Raised when the circuit's connection comes up again (perhaps from another network), so pages that decided who may see
    /// them when they loaded can ask again.
    /// </summary>
    public event Action? Reconnected;

    private string? Current() => accessor.HttpContext?.Connection.RemoteIpAddress?.ToString();
}

internal sealed class ClientAddressCircuitHandler(ClientAddress address) : CircuitHandler
{
    public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        address.Capture();
        return Task.CompletedTask;
    }
}
