using Microsoft.Extensions.Options;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.Profile;

/// <summary><see cref="ProfileOperations.GetOptions"/>: which fields the signed-in user may edit.</summary>
public sealed class ProfileOptionsOperation(SessionResolver sessions, IOptionsMonitor<ProfilePolicy> policy) : IBrokerOperation
{
    public string Name => ProfileOperations.GetOptions;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input, cancellationToken) is null)
        {
            return SessionResolver.InvalidSession(request);
        }

        var current = policy.CurrentValue;
        var editable = current.Editable;
        return BrokerResponse.Ok(request.Id, new ProfileEditingOptions(
            [.. ProfileFields.All.Where(field => editable.Contains(field.Attribute)).Select(field => field.Attribute)],
            current.PhotoEnabled,
            current.VerifyRecoveryEmail == VerificationMode.Required && editable.Contains(ProfileAttributes.RecoveryEmail)));
    }
}
