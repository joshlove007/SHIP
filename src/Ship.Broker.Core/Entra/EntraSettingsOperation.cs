using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Entra;

/// <summary><see cref="EntraOperations.GetSettings"/>: lets the portal show or hide "Sign in with Microsoft" and start the flow.</summary>
public sealed class EntraSettingsOperation(IOptionsMonitor<EntraSignInPolicy> policy) : IBrokerOperation
{
    public string Name => EntraOperations.GetSettings;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        var settings = policy.CurrentValue;
        var result = settings.IsAvailable
            ? new EntraSignInSettings(true, settings.NormalizedTenantId, settings.NormalizedClientId, settings.SignInAutomatically)
            : new EntraSignInSettings(false, null, null);
        return Task.FromResult(BrokerResponse.Ok(request.Id, result));
    }
}
