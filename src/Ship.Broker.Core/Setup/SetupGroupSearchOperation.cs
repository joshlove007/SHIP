using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Setup;

/// <summary>
/// <see cref="SetupOperations.SearchGroups"/>: the group picker for choosing the first admin group, run as the caller (S4U).
/// Only for a domain administrator, and only while policy.json names no admin group; Settings' own picker takes over after.
/// </summary>
public sealed partial class SetupGroupSearchOperation(SessionResolver sessions, SetupAccess access, ISettingsDirectory directory, ILogger<SetupGroupSearchOperation> logger)
    : IBrokerOperation
{
    public string Name => SetupOperations.SearchGroups;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SetupGroupSearchRequest>(request, out var input) || input.Session is null ||
            input.Query is { Length: > SetupGroupSearchRequest.MaxQueryLength } || input.Query?.Any(char.IsControl) == true)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } resolved)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = resolved.Account.SamAccountName;
        switch (access.Settings.AdminGroupState(out _))
        {
            case AdminGroupInPolicy.Written:
                return Refuse(request, account, SetupErrorCodes.AdminGroupSet, "SHIP already has an admin group.", "policy.json already names an admin group");
            case AdminGroupInPolicy.Unknown:
                return Refuse(request, account, SettingsErrorCodes.FilePending, $"{BrokerPolicy.FileName} on the domain controller can't be read as it is.", "policy.json can't be read");
        }

        if (access.AdminPolicy is not { } policy || SetupAccess.IsOutsideNetworks(policy, input.Session))
        {
            return Refuse(request, account, AdminErrorCodes.OutsideAllowedNetworks, "Setup is only available from your network.", "outside Admin:AllowedNetworks, or the Admin section can't be read");
        }

        switch ((await access.CheckCallerAsync(resolved.Account, null, cancellationToken))?.Administrator)
        {
            case SetupAdministrator.Yes:
                break;
            case SetupAdministrator.NotSupported:
                return Refuse(request, account, SetupErrorCodes.NotSupported, "This directory can't show domain administrators.", "direct LDAP mode");
            case SetupAdministrator.No:
                return Refuse(request, account, SetupErrorCodes.NotDomainAdministrator, "Only a domain administrator can choose SHIP's admin group.", "not a member of BUILTIN\\Administrators");
            default:
                return Refuse(request, account, SetupErrorCodes.CheckFailed, "SHIP couldn't check your account on the domain controller. Try again.", "the directory couldn't be checked");
        }

        var text = input.Query?.Trim() ?? string.Empty;
        var found = await directory.SearchAsync(
            resolved.Account,
            new SettingsDirectorySearch(SettingsDirectoryKind.Group, text, SettingsDirectoryText.Filter(SettingsDirectoryKind.Group, text), SettingsDirectorySearchOperation.MaxResults),
            cancellationToken);
        return BrokerResponse.Ok(request.Id, new SettingsDirectorySearchResult([.. found.Take(SettingsDirectorySearchOperation.MaxResults)], found.Count > SettingsDirectorySearchOperation.MaxResults));
    }

    private BrokerResponse Refuse(BrokerRequest request, string account, string errorCode, string message, string reason)
    {
        LogRefused(logger, account, reason);
        return BrokerResponse.Fail(request.Id, errorCode, message);
    }

    [LoggerMessage(EventId = 3403, Level = LogLevel.Warning, Message = "Setup's group search refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);
}
