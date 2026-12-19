using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.ClearQuestions"/>: removes a user's security answers so they can set new ones. In the
/// directory it runs with the helpdesk user's own rights; in SHIP's files, only where the helpdesk user's rights in the directory reach (<see cref="HelpdeskFileSecrets"/>). The user is told when <see cref="NotificationsPolicy.SecurityQuestionsChanged"/> is on.
/// </summary>
public sealed partial class HelpdeskClearQuestionsOperation(
    HelpdeskActions actions, SecurityQuestions questions, HelpdeskFileSecrets files, QuestionsThrottle throttle, SecurityNotices notices, ILogger<HelpdeskClearQuestionsOperation> logger) : IDirectoryWriteOperation
{
    public string Name => HelpdeskOperations.ClearQuestions;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, [HelpdeskAction.ClearQuestions], "clear security questions",
                (helpdesk, _, target, ct) => questions.PolicyOrNull is { Enabled: true } current
                    ? files.CheckAsync(helpdesk, target, current.Storage != ResponseStorage.DirectoryAttribute, "security answers", ct)
                    : Task.FromResult<HelpdeskActions.Refusal?>(new HelpdeskActions.Refusal(
                        r => BrokerResponse.Fail(r.Id, QuestionsErrorCodes.Disabled, "Security questions aren't turned on here."), "security questions are turned off")),
                ClearAsync, respond: null, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    private async Task<AdminChangeOutcome> ClearAsync(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken cancellationToken)
    {
        var outcome = await questions.Store.WriteAsync(target.Account, null, helpdesk.Account, cancellationToken);
        if (outcome == ResponseWriteOutcome.Written)
        {
            throttle.Reset(target.Sid);
            notices.ByHelpdesk(SecurityEvent.SecurityQuestionsCleared, target.Sid, target.User.Summary.SamAccountName, helpdesk.Account);
            return AdminChangeOutcome.Done;
        }

        if (outcome == ResponseWriteOutcome.Failed)
        {
            LogStoreRefused(logger, helpdesk.Account.SamAccountName, "security answers", target.User.Summary.SamAccountName);
        }

        return outcome == ResponseWriteOutcome.Denied ? AdminChangeOutcome.AccessDenied : AdminChangeOutcome.Failed;
    }

    [LoggerMessage(EventId = 7573, Level = LogLevel.Warning, Message = "Helpdesk {Helpdesk} couldn't clear the {What} of {Account}: the store refused the change.")]
    private static partial void LogStoreRefused(ILogger logger, string helpdesk, string what, string account);
}
