using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Start"/>: emails a code to the account's recovery address if, and only if, the account
/// may use recovery. The answer and its timing are the same for every username.
/// </summary>
public sealed class RecoveryStartOperation(RecoveryCoordinator recovery, OneTimeCodeService codes) : IBrokerOperation
{
    public string Name => RecoveryOperations.Start;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryStartRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !RecoveryCoordinator.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var candidate = await recovery.Directory.FindRecoveryAccountAsync(login, cancellationToken);
        var reason = RecoveryEligibility.Refusal(candidate, recovery.Policy);
        IssuedCode? code = null;
        if (reason is null && !recovery.Throttle.TryReserveAttempt(candidate!.Account.Sid))
        {
            reason = "throttled after repeated attempts";
        }

        if (reason is null && (code = codes.Issue(RecoveryCoordinator.CodePurpose, candidate!.Account.Sid)) is null)
        {
            reason = "a code was sent less than a minute ago";
        }

        if (code is null)
        {
            RecoveryCoordinator.LogCodeNotSent(recovery.Logger, candidate?.Account.SamAccountName ?? login, reason!);
        }
        else
        {
            _ = recovery.SendInBackground(RecoveryCoordinator.CodeMail(candidate!, code), candidate!.Account.SamAccountName, isCode: true);
        }

        await recovery.HoldUntilFloorAsync(started, cancellationToken);
        return BrokerResponse.Ok(request.Id, new RecoveryStartResult(RecoveryCoordinator.StartMessage, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime));
    }
}
