using Microsoft.Extensions.Options;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Registration;

/// <summary><see cref="RegistrationOperations.GetSettings"/>: lets the portal show or hide the registration form.</summary>
public sealed class RegistrationSettingsOperation(IOptionsMonitor<RegistrationPolicy> policy) : IBrokerOperation
{
    public string Name => RegistrationOperations.GetSettings;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        var settings = policy.CurrentValue;
        var result = settings.IsAvailable
            ? new RegistrationSettings(true, settings.NormalizedUpnSuffix, settings.RequireApproval, settings.VerifyRecoveryEmail == VerificationMode.Required)
            : new RegistrationSettings(false, null, false);
        return Task.FromResult(BrokerResponse.Ok(request.Id, result));
    }
}
