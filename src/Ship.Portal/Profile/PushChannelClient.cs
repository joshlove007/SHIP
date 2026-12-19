using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Profile;

/// <summary>Broker calls for your own push channel (ntfy, Gotify, Pushover, Telegram, Signal) in My profile.</summary>
internal sealed class PushChannelClient(BrokerClient broker)
{
    public Task<BrokerResult<PushChannelStatus>> GetMineAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<PushChannelStatus>(PushChannelOperations.Mine, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<PushCodeSent>> SendCodeAsync(ClaimsPrincipal user, string kind, string address, CancellationToken cancellationToken) =>
        broker.CallAsync<PushCodeSent>(PushChannelOperations.SendCode, new PushCodeRequest(ShipClaims.ToSessionRequest(user), kind, address), cancellationToken);

    public Task<BrokerResult<PushChannelStatus>> ConfirmAsync(ClaimsPrincipal user, string kind, string address, string code, string? clientAddress, CancellationToken cancellationToken) =>
        broker.CallAsync<PushChannelStatus>(
            PushChannelOperations.Confirm, new PushConfirmRequest(ShipClaims.ToSessionRequest(user), kind, address, code), cancellationToken, clientAddress: clientAddress);

    public Task<BrokerResult<PushChannelStatus>> RemoveAsync(ClaimsPrincipal user, string? clientAddress, CancellationToken cancellationToken) =>
        broker.CallAsync<PushChannelStatus>(PushChannelOperations.Remove, ShipClaims.ToSessionRequest(user), cancellationToken, clientAddress: clientAddress);

    /// <summary>What to tell the user when a call didn't work (session and re-sign-in cases are handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            PushChannelErrorCodes.Unavailable or PushChannelErrorCodes.InvalidAddress or PushChannelErrorCodes.InvalidCode or
                PushChannelErrorCodes.SendFailed or PushChannelErrorCodes.NotSaved or BrokerErrorCodes.Throttled
                when result.ErrorMessage is { Length: > 0 } message => message,
            _ => Components.Common.ShipText.DescribeForEveryone(result.ErrorCode, "That didn't work. Try again in a moment."),
        };
    }
}
