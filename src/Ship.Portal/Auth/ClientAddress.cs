using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.HttpOverrides;

namespace Ship.Portal.Auth;

/// <summary>
/// The browser's address (after the trusted proxy's X-Forwarded-For) for the current request or circuit, used to key
/// per-client limits and sent to the broker with admin requests (<c>Admin:AllowedNetworks</c>). Pages reached by in-app
/// navigation have no HttpContext of their own, so the address is captured when the circuit's connection comes up (again
/// on every reconnect) and kept for the life of the circuit.
/// </summary>
internal sealed class ClientAddress(IHttpContextAccessor accessor)
{
    private string? _captured;
    private string? _verified;
    private bool _verifiedCaptured;

    public string? Value => _captured ?? Current();

    /// <summary>
    /// The address only when SHIP is sure of it, for deciding who may use the admin console: null when there's none, or when an
    /// X-Forwarded-For header is left over after the trusted proxies' were read (it came through a proxy SHIP doesn't trust, or
    /// through more proxies than it reads), since the address is then a proxy's rather than the browser's.
    /// </summary>
    public string? Verified => _verifiedCaptured ? _verified : Verify(accessor.HttpContext);

    internal void Capture()
    {
        _captured = Current() ?? _captured;
        if (accessor.HttpContext is { } context)
        {
            _verified = Verify(context);
            _verifiedCaptured = true;
        }
    }

    private string? Current() => accessor.HttpContext?.Connection.RemoteIpAddress?.ToString();

    internal static string? Verify(HttpContext? context)
    {
        if (context?.Connection.RemoteIpAddress is not { } address ||
            context.Request.Headers[ForwardedHeadersDefaults.XForwardedForHeaderName].Count > 0)
        {
            return null;
        }

        return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
    }
}

internal sealed class ClientAddressCircuitHandler(ClientAddress address) : CircuitHandler
{
    public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        address.Capture();
        return Task.CompletedTask;
    }
}
