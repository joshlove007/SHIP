using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Profile;

/// <summary><see cref="ProfileOperations.RemovePhoto"/>: clears the signed-in user's photo and thumbnail.</summary>
public sealed class ProfilePhotoRemoveOperation(SessionResolver sessions, ProfileWriter writer, IOptionsMonitor<ProfilePolicy> policy) : IDirectoryWriteOperation
{
    public string Name => ProfileOperations.RemovePhoto;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        if (!policy.CurrentValue.PhotoEnabled)
        {
            return ProfileResponses.PhotoDisabled(request);
        }

        AttributeChange[] changes = [new(ProfileAttributes.Photo), new(ProfileAttributes.Thumbnail)];
        return ProfileResponses.From(request, (await writer.WriteAsync(account, changes, cancellationToken)).Outcome, changes);
    }
}
