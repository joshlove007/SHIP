using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.LinkCheck"/>: whether a "set your password" link still works, and for whom. Anonymous: every
/// link that doesn't work (unknown, expired, used, or links turned off since) gets the same answer, no sooner than the
/// broker's failure floor.
/// </summary>
public sealed partial class HelpdeskLinkCheckOperation(
    HelpdeskLinks links, IOptionsMonitor<HelpdeskPolicy> policy, BrokerOperationOptions options, TimeProvider timeProvider, ILogger<HelpdeskLinkCheckOperation> logger)
    : IBrokerOperation
{
    public const string InvalidMessage = "This link doesn't work any more. It may have expired or been used already. Ask your helpdesk for a new one.";

    public string Name => HelpdeskOperations.LinkCheck;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskLinkRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var started = timeProvider.GetTimestamp();
        if (policy.CurrentOrNull() is { Enabled: true, AllowPasswordReset: true, LinkAddress: not null } && links.Find(input.Token) is { } link)
        {
            return BrokerResponse.Ok(request.Id, new HelpdeskLinkInfo(link.SamAccountName, link.DisplayName, link.ExpiresAt));
        }

        LogRefused(logger);
        await HoldAsync(options, timeProvider, started, cancellationToken);
        return BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.LinkInvalid, InvalidMessage);
    }

    /// <summary>Waits out what's left of <see cref="BrokerOperationOptions.MinimumFailureDuration"/> since <paramref name="started"/>.</summary>
    internal static async Task HoldAsync(BrokerOperationOptions options, TimeProvider timeProvider, long started, CancellationToken cancellationToken)
    {
        var remaining = options.MinimumFailureDuration - timeProvider.GetElapsedTime(started);
        if (remaining > TimeSpan.Zero)
        {
            await Task.Delay(remaining, timeProvider, cancellationToken);
        }
    }

    [LoggerMessage(EventId = 7570, Level = LogLevel.Warning, Message = "A set-password link was refused: it's unknown, expired or used, or links are turned off.")]
    private static partial void LogRefused(ILogger logger);
}
