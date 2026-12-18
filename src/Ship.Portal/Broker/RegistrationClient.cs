using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Ship.Channel;

namespace Ship.Portal.Broker;

/// <summary>Calls for new-user self-registration. The broker decides everything; this only carries the form.</summary>
internal sealed class RegistrationClient(BrokerClient broker)
{
    public Task<BrokerResult<RegistrationSettings>> GetSettingsAsync(CancellationToken cancellationToken) =>
        broker.CallAsync<RegistrationSettings>(RegistrationOperations.GetSettings, null, cancellationToken);

    public Task<BrokerResult<RegistrationResult>> RegisterAsync(RegistrationRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<RegistrationResult>(RegistrationOperations.Register, request, cancellationToken);
}

/// <summary>
/// Limits registration attempts per client address, like the sign-in limiter does for sign-in posts. The registration
/// form submits inside a Blazor circuit rather than as an HTTP request, so the ASP.NET rate limiter can't see it.
/// The broker also caps registrations per hour for everyone together.
/// </summary>
internal sealed class RegistrationLimiter : IDisposable
{
    public const int PermitLimit = 5;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    private readonly PartitionedRateLimiter<string> _limiter = PartitionedRateLimiter.Create<string, string>(client =>
        RateLimitPartition.GetFixedWindowLimiter(client, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = PermitLimit,
            Window = Window,
            QueueLimit = 0,
        }));

    /// <summary>Takes one attempt for <paramref name="clientAddress"/>; false when it has none left in this window.</summary>
    public bool TryAcquire(string? clientAddress)
    {
        using var lease = _limiter.AttemptAcquire(string.IsNullOrEmpty(clientAddress) ? "unknown" : clientAddress);
        return lease.IsAcquired;
    }

    public void Dispose() => _limiter.Dispose();
}

/// <summary>The address of the browser behind the current circuit (after the trusted proxy's X-Forwarded-For).</summary>
internal sealed class ClientAddress
{
    public string? Value { get; set; }
}

/// <summary>Records the client address when a circuit connects, while the connection's HTTP request is still at hand.</summary>
internal sealed class ClientAddressCircuitHandler(IHttpContextAccessor accessor, ClientAddress address) : CircuitHandler
{
    public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        if (accessor.HttpContext?.Connection.RemoteIpAddress is { } remote)
        {
            address.Value = remote.ToString();
        }

        return Task.CompletedTask;
    }
}

internal static class RegistrationServices
{
    public static void AddShipRegistration(this WebApplicationBuilder builder)
    {
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddSingleton<RegistrationClient>();
        builder.Services.AddSingleton<RegistrationLimiter>();
        builder.Services.AddScoped<ClientAddress>();
        builder.Services.AddScoped<CircuitHandler, ClientAddressCircuitHandler>();
    }
}
