using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Recovery;

/// <summary>
/// <see cref="RecoveryOperations.Questions"/>: the security questions to answer before any other proof. The account's own
/// questions when it may start with them (eligible, its profile uses questions without requiring the emailed code first,
/// enough answers set up), and otherwise decoys, picked the same way every time for that username. Same shape, same time
/// floor, whatever the account.
/// </summary>
public sealed partial class RecoveryQuestionsOperation(
    RecoveryCoordinator recovery,
    IRecoveryDirectory directory,
    RecoveryProfiles profiles,
    RecoveryFlow flow,
    RecoveryProgress progress,
    SecurityQuestions questions,
    ILogger<RecoveryQuestionsOperation> logger) : IBrokerOperation
{
    public string Name => RecoveryOperations.Questions;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RecoveryQuestionsRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (recovery.RefuseIfUnavailable(request) is { } unavailable)
        {
            return unavailable;
        }

        var started = recovery.Now();
        var (candidate, lookupFailure) = await recovery.FindCandidateAsync(directory, login, cancellationToken);
        var match = lookupFailure is null ? await profiles.MatchAsync(candidate, cancellationToken) : RecoveryMatch.Refused(lookupFailure);
        var (asked, reason) = await AskedAsync(candidate, match, input.PortalSessionId, cancellationToken);
        var shown = asked?.Select(response => response.Question).ToList() ?? questions.Decoys(login, await directory.GetUpnSuffixesAsync(cancellationToken));
        LogQuestionsShown(logger, candidate?.Account.SamAccountName ?? login, reason ?? "the account's own questions");
        await recovery.HoldUntilFloorAsync(started, cancellationToken);
        return BrokerResponse.Ok(request.Id, new RecoveryQuestionsResult([.. shown.Select(text => new RecoveryQuestion(text))]));
    }

    private async Task<(IReadOnlyList<StoredResponse>? Asked, string? Reason)> AskedAsync(
        RecoveryAccount? candidate, RecoveryMatch match, string portalSessionId, CancellationToken cancellationToken)
    {
        if (match.Profile is not { } profile)
        {
            return (null, "decoys, " + match.Refusal);
        }

        if (profile.SecurityQuestions == RecoveryMethodUse.Off)
        {
            return (null, $"decoys, the recovery profile '{profile.Name}' doesn't use security questions");
        }

        if (profile.EmailCode == RecoveryMethodUse.Required && !progress.Get(portalSessionId, candidate!.Account.Sid).Email)
        {
            return (null, $"decoys, the recovery profile '{profile.Name}' asks for the emailed code first");
        }

        return await flow.QuestionsAsync(candidate!, profile, cancellationToken) is { } asked
            ? (asked.Asked, null)
            : (null, "decoys, not enough security answers set up");
    }

    [LoggerMessage(EventId = 6110, Level = LogLevel.Information, Message = "Security questions shown for '{Login}': {Which}.")]
    private static partial void LogQuestionsShown(ILogger logger, string login, string which);
}
