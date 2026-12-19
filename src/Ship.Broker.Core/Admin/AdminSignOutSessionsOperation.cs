using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminOperations.SignOutSessions"/>: the portal keeps the sessions, so the broker's part is the decision and the
/// record. The shared admin path checks the admin, reads the user as them and applies the protected-account rules; the
/// answer names the account (its SID) whose sessions the portal then signs out.
/// </summary>
public sealed partial class AdminSignOutSessionsOperation(AdminActions actions, ILogger<AdminSignOutSessionsOperation> logger) : IBrokerOperation
{
    public string Name => AdminOperations.SignOutSessions;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        BrokerRequests.TryRead<AdminUserRequest>(request, out var input)
            ? actions.RunAsync(request, input.Session, input.Target, "sign out of SHIP everywhere", alwaysNeedsRecentSignIn: false, check: null,
                (admin, user, _) =>
                {
                    LogSignedOut(logger, admin.Account.SamAccountName, user.Summary.SamAccountName);
                    return Task.FromResult(AdminChangeOutcome.Done);
                }, cancellationToken)
            : Task.FromResult(BrokerRequests.InvalidRequest(request));

    [LoggerMessage(EventId = 5200, Level = LogLevel.Warning, Message = "Admin {Admin} signed {Account} out of SHIP everywhere.")]
    private static partial void LogSignedOut(ILogger logger, string admin, string account);
}
