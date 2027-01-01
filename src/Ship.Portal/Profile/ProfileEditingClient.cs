using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;

namespace Ship.Portal.Profile;

/// <summary>Broker calls for editing your own profile and photo.</summary>
internal sealed class ProfileEditingClient(BrokerClient broker, DockChanges changes)
{
    // The broker waits for the mail server before it answers, so the user hears when an address can't take mail.
    private static readonly TimeSpan SendCodeTimeout = TimeSpan.FromSeconds(60);

    public Task<BrokerResult<ProfileEditingOptions>> GetOptionsAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<ProfileEditingOptions>(ProfileOperations.GetOptions, ShipClaims.ToSessionRequest(user), cancellationToken);

    /// <param name="clientAddress">The browser's address, for the notice the owner may get about a changed recovery email or phone.</param>
    public Task<BrokerResult<ProfileChangeResult>> UpdateAsync(ClaimsPrincipal user, IReadOnlyDictionary<string, string?> values, string? clientAddress, CancellationToken cancellationToken) =>
        Saved(user, broker.CallAsync<ProfileChangeResult>(ProfileOperations.Update, new ProfileUpdateRequest(ShipClaims.ToSessionRequest(user), values), cancellationToken, clientAddress: clientAddress));

    public Task<BrokerResult<ProfileChangeResult>> SetPhotoAsync(ClaimsPrincipal user, byte[] photo, byte[] thumbnail, CancellationToken cancellationToken) =>
        Saved(user, broker.CallAsync<ProfileChangeResult>(ProfileOperations.SetPhoto, new ProfilePhotoRequest(ShipClaims.ToSessionRequest(user), photo, thumbnail), cancellationToken));

    public Task<BrokerResult<ProfileChangeResult>> RemovePhotoAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        Saved(user, broker.CallAsync<ProfileChangeResult>(ProfileOperations.RemovePhoto, ShipClaims.ToSessionRequest(user), cancellationToken));

    /// <summary>Emails a code to <paramref name="address"/>; nothing is saved until <see cref="ConfirmRecoveryEmailAsync"/>.</summary>
    public Task<BrokerResult<ContactCodeSent>> SendRecoveryEmailCodeAsync(ClaimsPrincipal user, string address, CancellationToken cancellationToken) =>
        broker.CallAsync<ContactCodeSent>(ContactVerificationOperations.SendProfileCode,
            new ContactCodeRequest(ShipClaims.ToSessionRequest(user), ProfileAttributes.RecoveryEmail, address), cancellationToken, SendCodeTimeout);

    /// <summary>Saves <paramref name="address"/> as the recovery email if <paramref name="code"/> is the one sent to it.</summary>
    public Task<BrokerResult<ProfileChangeResult>> ConfirmRecoveryEmailAsync(ClaimsPrincipal user, string address, string code, string? clientAddress, CancellationToken cancellationToken) =>
        Saved(user, broker.CallAsync<ProfileChangeResult>(ContactVerificationOperations.ConfirmProfile,
            new ContactConfirmRequest(ShipClaims.ToSessionRequest(user), ProfileAttributes.RecoveryEmail, address, code), cancellationToken, clientAddress: clientAddress));

    // A partly saved change is a save too.
    private async Task<BrokerResult<ProfileChangeResult>> Saved(ClaimsPrincipal user, Task<BrokerResult<ProfileChangeResult>> call)
    {
        var result = await call;
        if (result.Value is not null || result.ErrorCode == ProfileErrorCodes.PartlySaved)
        {
            changes.Own(user);
        }

        return result;
    }

    /// <summary>What to tell the user when a change didn't go through (the session case is handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            BrokerErrorCodes.Unavailable => Components.Common.ShipText.UnavailableForEveryone,
            BrokerErrorCodes.UnknownOperation => Components.Common.ShipText.NeedsUpdateForEveryone,
            Embedding.FrameGuard.Refused or Embedding.FrameGuard.HostLost or Embedding.ConfirmOnRefusal.Cancelled => Components.Common.ShipText.Describe(result.ErrorCode),
            BrokerErrorCodes.Denied or ProfileErrorCodes.NotEditable or ProfileErrorCodes.InvalidValue or ProfileErrorCodes.InvalidPhoto or ProfileErrorCodes.PhotoDisabled or
                ProfileErrorCodes.PartlySaved or ProfileErrorCodes.VerificationRequired or BrokerErrorCodes.Throttled or ContactVerificationErrorCodes.InvalidCode or
                ContactVerificationErrorCodes.Unavailable or ContactVerificationErrorCodes.SendFailed
                when result.ErrorMessage is { Length: > 0 } message => message,
            _ => "Your change couldn't be saved. Try again in a moment.",
        };
    }
}
