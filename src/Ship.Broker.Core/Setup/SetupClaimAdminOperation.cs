using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Setup;

/// <summary>
/// <see cref="SetupOperations.ClaimAdmin"/>: the only way SHIP writes <c>Admin:Group</c> outside Settings, for the first admin
/// on a fresh install. It sets the group only when all of these hold: policy.json names no admin group (checked again under
/// the Settings lock, right before writing), the caller has a valid session with a recent sign-in, their own token on the DC
/// holds BUILTIN\Administrators, and they're a member of the group (nested groups count). Anything that can't be told
/// refuses, and every outcome is logged (events 3400 to 3402). Once the group is set this always refuses.
/// </summary>
/// <remarks>It runs under the <see cref="DirectoryWriteLock"/> like every other policy change.</remarks>
public sealed partial class SetupClaimAdminOperation(SessionResolver sessions, SetupAccess access, TimeProvider timeProvider, ILogger<SetupClaimAdminOperation> logger)
    : IDirectoryWriteOperation
{
    public const string NoSession = "(no valid session)";

    public string Name => SetupOperations.ClaimAdmin;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SetupClaimAdminRequest>(request, out var input) || input.Session is null || !IsValidGroup(input.Group))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var group = input.Group.Trim();
        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } resolved)
        {
            LogRefused(logger, NoSession, group, "no valid session");
            return SessionResolver.InvalidSession(request);
        }

        var account = resolved.Account.SamAccountName;
        if (access.Settings.AdminGroupState(out _) == AdminGroupInPolicy.Written)
        {
            return Refuse(request, account, group, SetupErrorCodes.AdminGroupSet, "SHIP already has an admin group. Change it in Settings, Directory admin.",
                "policy.json already names an admin group");
        }

        if (access.AdminPolicy is not { } policy)
        {
            return Refuse(request, account, group, SettingsErrorCodes.Unreadable,
                $"The Admin section of {BrokerPolicy.FileName} on the domain controller can't be read, so nothing was changed. Fix it there first.",
                "the Admin section can't be read");
        }

        if (!resolved.Ticket.IsRecentSignIn(policy.ProtectedActionMaxSignInAge, timeProvider.GetUtcNow()))
        {
            return Refuse(request, account, group, AdminErrorCodes.ReauthenticationRequired, "Choosing the admin group needs a recent sign-in. Sign in again to continue.",
                $"signed in {resolved.Ticket.SignedInAt?.ToString("u", System.Globalization.CultureInfo.InvariantCulture) ?? "at an unknown time"}, longer ago than the policy allows for changes");
        }

        if (SetupAccess.IsOutsideNetworks(policy, input.Session))
        {
            return Refuse(request, account, group, AdminErrorCodes.OutsideAllowedNetworks, "Setup is only available from your network.",
                $"{SetupAccess.Describe(input.Session.ClientAddress)} is outside Admin:AllowedNetworks");
        }

        var outcome = await access.Settings.ClaimAdminGroupAsync(account, group, async ct => await VerifyAsync(resolved.Account, group, ct), cancellationToken);
        if (!outcome.IsClaimed)
        {
            return Refuse(request, account, group, outcome.ErrorCode!, outcome.Message!, outcome.Reason!);
        }

        var address = SetupAccess.Describe(input.Session.ClientAddress);
        LogClaimed(logger, account, group, address);
        return BrokerResponse.Ok(request.Id, new SetupClaimAdminResult(group));
    }

    /// <summary>A group name or DN: not blank, within the setting's length, and without control characters.</summary>
    public static bool IsValidGroup(string? group) =>
        !string.IsNullOrWhiteSpace(group) && group.Trim().Length <= SetupClaimAdminRequest.MaxGroupLength && !group.Any(char.IsControl);

    // Runs under the Settings lock, so nothing changes policy.json between this and the write.
    private async Task<AdminGroupClaim?> VerifyAsync(DirectoryAccount account, string group, CancellationToken cancellationToken)
    {
        var caller = await access.CheckCallerAsync(account, group, cancellationToken);
        if (caller is { Administrator: SetupAdministrator.Yes })
        {
            // Told by SID, never by name; a group whose SID can't be read can't be shown to be a narrow one.
            switch (await access.GroupSidAsync(account, group, cancellationToken))
            {
                case null:
                    caller = null;
                    break;
                case "":
                    // No such group: the membership check below says so.
                    break;
                case var sid when BroadGroups.IsBroad(sid):
                    return AdminGroupClaim.Refused(SetupErrorCodes.BroadGroup, BroadGroups.Refusal, $"{sid} takes in everyone or every computer");
            }
        }

        return caller switch
        {
            null => AdminGroupClaim.Refused(SetupErrorCodes.CheckFailed,
                "SHIP couldn't check your account on the domain controller, so nothing was changed. Try again.", "the directory couldn't be checked"),
            { Administrator: SetupAdministrator.NotSupported } => AdminGroupClaim.Refused(SetupErrorCodes.NotSupported,
                $"In direct LDAP mode SHIP can't tell who is a domain administrator. Set Admin:Group in {BrokerPolicy.FileName} in the portal's config folder instead.",
                "this directory can't show domain administrators (direct LDAP mode)"),
            { Administrator: not SetupAdministrator.Yes } => AdminGroupClaim.Refused(SetupErrorCodes.NotDomainAdministrator,
                "Only a domain administrator can choose SHIP's admin group. Sign in with an account in Domain Admins.",
                "not a member of BUILTIN\\Administrators"),
            { Group: SetupGroupMembership.NotFound } => AdminGroupClaim.Refused(SetupErrorCodes.GroupNotFound,
                "There's no group by that name. Pick one from the list.", "no such group"),
            { Group: not SetupGroupMembership.Yes } => AdminGroupClaim.Refused(SetupErrorCodes.NotInGroup,
                "You aren't a member of this group, so choosing it would lock you out of Settings. Choose a group you're in.",
                "not a member of the group"),
            _ => null,
        };
    }

    private BrokerResponse Refuse(BrokerRequest request, string account, string group, string errorCode, string message, string reason)
    {
        LogRefused(logger, account, group, reason);
        return BrokerResponse.Fail(request.Id, errorCode, message);
    }

    [LoggerMessage(EventId = 3400, Level = LogLevel.Information, Message = "Setup: {Account} chose {Group} as SHIP's admin group (Admin:Group), as a domain administrator and a member of it, from {Address}.")]
    private static partial void LogClaimed(ILogger logger, string account, string group, string address);

    [LoggerMessage(EventId = 3401, Level = LogLevel.Warning, Message = "Choosing the admin group during setup refused for {Account} ({Group}): {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string group, string reason);
}
