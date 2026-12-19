using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminOperations.ClearQuestions"/>: removes a user's security answers, for example when they forgot them or
/// they may be known to someone else. Always needs a recent sign-in. In the directory it runs with the admin's own rights.
/// </summary>
public sealed partial class AdminClearQuestionsOperation(AdminActions actions, SecurityQuestions questions, QuestionsThrottle throttle, SecurityNotices notices, ILogger<AdminClearQuestionsOperation> logger) : IDirectoryWriteOperation
{
    public string Name => AdminOperations.ClearQuestions;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "clear security questions", alwaysNeedsRecentSignIn: true,
                (_, _) => questions.Policy.Enabled ? null : (QuestionsErrorCodes.Disabled, "Security questions aren't turned on here.", "security questions are turned off"),
                ClearAsync, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    private async Task<AdminChangeOutcome> ClearAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        var outcome = await questions.Store.WriteAsync(AdminActions.ToAccount(user), null, admin.Account, cancellationToken);
        if (outcome == ResponseWriteOutcome.Written)
        {
            throttle.Reset(user.Summary.Sid);
            notices.ByAdmin(SecurityEvent.SecurityQuestionsCleared, user.Summary.Sid, user.Summary.SamAccountName, admin.Account);
            return AdminChangeOutcome.Done;
        }

        if (outcome == ResponseWriteOutcome.Failed)
        {
            LogStoreRefused(logger, admin.Account.SamAccountName, user.Summary.SamAccountName);
        }

        return outcome == ResponseWriteOutcome.Denied ? AdminChangeOutcome.AccessDenied : AdminChangeOutcome.Failed;
    }

    [LoggerMessage(EventId = 6111, Level = LogLevel.Warning, Message = "Admin {Admin} couldn't clear the security answers of {Account}: the store refused the change.")]
    private static partial void LogStoreRefused(ILogger logger, string admin, string account);
}
