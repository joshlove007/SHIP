using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Ship.Portal.Auth;

/// <summary>
/// The browser's address (after the trusted proxy's X-Forwarded-For) for the current request or circuit, used to key
/// per-client limits. Pages reached by in-app navigation have no HttpContext of their own, so the address is captured
/// when the circuit's connection comes up and kept for the life of the circuit.
/// </summary>
internal sealed class ClientAddress(IHttpContextAccessor accessor)
{
    private string? _captured;

    public string? Value => _captured ?? Current();

    internal void Capture() => _captured = Current() ?? _captured;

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
