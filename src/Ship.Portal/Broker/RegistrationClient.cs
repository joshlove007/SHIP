using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Ship.Channel;
using Ship.Portal.BotCheck;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for new-user self-registration. The broker decides everything; this only carries the form, after checking the
/// bot check (<see cref="BotCheckService"/>) for the calls that create an account or send mail.
/// </summary>
internal sealed class RegistrationClient(BrokerClient broker, BotCheckService botChecks)
{
    public Task<BrokerResult<RegistrationSettings>> GetSettingsAsync(CancellationToken cancellationToken) =>
        broker.CallAsync<RegistrationSettings>(RegistrationOperations.GetSettings, null, cancellationToken);

    public async Task<BrokerResult<RegistrationResult>> RegisterAsync(RegistrationRequest request, string? client, BotCheckProof? proof, CancellationToken cancellationToken) =>
        await botChecks.PassesAsync(BotCheckPurpose.Registration, client, proof, cancellationToken)
            ? await broker.CallAsync<RegistrationResult>(RegistrationOperations.Register, request, cancellationToken)
            : Refused<RegistrationResult>();

    /// <summary>Asks the broker to email a code to <paramref name="email"/> for this browser session (when the address can get mail).</summary>
    public async Task<BrokerResult<ContactCodeSent>> SendEmailCodeAsync(string email, string portalSessionId, string? client, BotCheckProof? proof, CancellationToken cancellationToken) =>
        await botChecks.PassesAsync(BotCheckPurpose.Registration, client, proof, cancellationToken)
            ? await broker.CallAsync<ContactCodeSent>(ContactVerificationOperations.SendRegistrationCode, new RegistrationCodeRequest(email, portalSessionId), cancellationToken)
            : Refused<ContactCodeSent>();

    /// <summary>Trades the code for a proof that <see cref="RegisterAsync"/> sends along with the same address and session.</summary>
    public Task<BrokerResult<RegistrationEmailProof>> ConfirmEmailAsync(string email, string code, string portalSessionId, CancellationToken cancellationToken) =>
        broker.CallAsync<RegistrationEmailProof>(ContactVerificationOperations.ConfirmRegistration, new RegistrationConfirmRequest(email, code, portalSessionId), cancellationToken);

    // The answer the form gives any failure it has no more to say about, whoever the details belong to.
    private static BrokerResult<T> Refused<T>()
        where T : class =>
        new(null, BrokerErrorCodes.Denied, ShipText.SomethingWentWrong);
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

internal static class RegistrationServices
{
    public static void AddShipRegistration(this WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton<RegistrationClient>();
        builder.Services.AddSingleton<RegistrationLimiter>();
    }
}
