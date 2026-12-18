using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary>
/// The front door of every people operation: a valid session ticket, people search turned on, and every excluded group
/// found, so a typo in the policy hides nobody by accident. The policy is read fresh for each request.
/// </summary>
public sealed partial class PeopleGate(
    SessionResolver sessions, IPeopleDirectory directory, IOptionsMonitor<PeoplePolicy> policy, ILogger<PeopleGate> logger)
{
    public PeoplePolicy Policy => policy.CurrentValue;

    /// <summary>The signed-in user and this request's scope, or the response refusing the request.</summary>
    public async Task<(PeopleSession? Session, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (await sessions.ResolveAsync(session, cancellationToken) is not { } account)
        {
            return (null, SessionResolver.InvalidSession(request));
        }

        var current = Policy;
        if (!current.Enabled)
        {
            LogRefused(logger, account.SamAccountName, request.Operation, "people search is turned off");
            return (null, BrokerResponse.Fail(request.Id, PeopleErrorCodes.Disabled, "People search is turned off."));
        }

        var groups = new List<string>();
        foreach (var group in current.ExcludeGroups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()))
        {
            if (await directory.FindGroupAsync(account, group, cancellationToken) is not { } dn)
            {
                LogExcludedGroupMissing(logger, group, account.SamAccountName);
                return (null, BrokerResponse.Fail(request.Id, PeopleErrorCodes.Misconfigured,
                    "People search isn't available right now. An administrator needs to check its settings."));
            }

            groups.Add(dn);
        }

        return (new PeopleSession(account, new PeopleScope(current, groups)), null);
    }

    [LoggerMessage(EventId = 9003, Level = LogLevel.Warning, Message = "People search refused for {Account} ({Operation}): {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string operation, string reason);

    [LoggerMessage(EventId = 9004, Level = LogLevel.Warning,
        Message = "The group '{Group}' in the People ExcludeGroups policy wasn't found (or {Account} can't read it), so people search was refused rather than show its members.")]
    private static partial void LogExcludedGroupMissing(ILogger logger, string group, string account);
}
