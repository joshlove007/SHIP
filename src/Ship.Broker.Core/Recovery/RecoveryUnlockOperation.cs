using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Unlock"/>: with a valid reset token, clears a lockout with the broker's own rights and
/// leaves the password alone, when the account's recovery profile allows it (<see cref="RecoveryGrantGate"/> checks the
/// rest). The owner hears about it through the "account unlocked" security notice.
/// </summary>
public sealed partial class RecoveryUnlockOperation(
    RecoveryGrantGate gate,
    IRecoveryDirectory directory,
    RecoveryProgress progress,
    RecoveryThrottle throttle,
    SecurityNotices notices,
    ILogger<RecoveryUnlockOperation> logger) : IDirectoryChangeOperation
{
    public string Name => RecoveryOperations.Unlock;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryUnlockRequest>(request, out var input) ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        return await gate.RunAsync(request, input.ResetToken, input.PortalSessionId, unlocking: true, profile => profile.CanUnlockOnly, async use =>
        {
            var account = use.Candidate.Account;
            // Unlocking twice does no harm, so a failure leaves the token for another try.
            await directory.UnlockAsync(account, cancellationToken);
            use.Spend();
            throttle.Reset(account.Sid);
            progress.Clear(input.PortalSessionId, account.Sid);
            var how = RecoveryResetOperation.HowProven(use.Grant);
            LogUnlocked(logger, account.SamAccountName, how, use.Profile.Name);
            if (use.Profile.NotifyOnReset)
            {
                notices.ByOwner(SecurityEvent.AccountUnlocked, account, request);
            }

            return BrokerResponse.Ok(request.Id, new RecoveryUnlockResult(account.SamAccountName));
        }, cancellationToken);
    }

    [LoggerMessage(EventId = 6013, Level = LogLevel.Information, Message = "{Account} was unlocked through recovery {How} (recovery profile '{Profile}'); the password was not changed.")]
    private static partial void LogUnlocked(ILogger logger, string account, string how, string profile);
}
