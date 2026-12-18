using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Profile;

/// <summary>Broker calls for editing your own profile and photo.</summary>
internal sealed class ProfileEditingClient(BrokerClient broker)
{
    public Task<BrokerResult<ProfileEditingOptions>> GetOptionsAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<ProfileEditingOptions>(ProfileOperations.GetOptions, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<ProfileChangeResult>> UpdateAsync(ClaimsPrincipal user, IReadOnlyDictionary<string, string?> values, CancellationToken cancellationToken) =>
        broker.CallAsync<ProfileChangeResult>(ProfileOperations.Update, new ProfileUpdateRequest(ShipClaims.ToSessionRequest(user), values), cancellationToken);

    public Task<BrokerResult<ProfileChangeResult>> SetPhotoAsync(ClaimsPrincipal user, byte[] photo, byte[] thumbnail, CancellationToken cancellationToken) =>
        broker.CallAsync<ProfileChangeResult>(ProfileOperations.SetPhoto, new ProfilePhotoRequest(ShipClaims.ToSessionRequest(user), photo, thumbnail), cancellationToken);

    public Task<BrokerResult<ProfileChangeResult>> RemovePhotoAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<ProfileChangeResult>(ProfileOperations.RemovePhoto, ShipClaims.ToSessionRequest(user), cancellationToken);

    /// <summary>What to tell the user when a change didn't go through (the session case is handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            BrokerErrorCodes.Unavailable => "SHIP can't reach the domain controller right now. Try again shortly.",
            BrokerErrorCodes.UnknownOperation => "The SHIP broker on your domain controller needs an update before profiles can be edited.",
            BrokerErrorCodes.Denied or ProfileErrorCodes.NotEditable or ProfileErrorCodes.InvalidValue or ProfileErrorCodes.InvalidPhoto or ProfileErrorCodes.PhotoDisabled or
                ProfileErrorCodes.PartlySaved
                when result.ErrorMessage is { Length: > 0 } message => message,
            _ => "Your change couldn't be saved. Try again in a moment.",
        };
    }
}
