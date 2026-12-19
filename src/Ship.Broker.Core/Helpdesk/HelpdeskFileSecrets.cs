using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// Clearing security answers or resetting an authenticator kept in SHIP's own files: the file store writes with the broker's
/// rights, so Active Directory's delegation never sees the change. Before it, the helpdesk user must be allowed by Active
/// Directory to write <see cref="Marker"/> on the user (the "force a password change" part of a delegated password reset,
/// read as the helpdesk user from <c>allowedAttributesEffective</c>), so the files reach no further than their AD rights.
/// Anything that keeps SHIP from telling refuses. Kept in an attribute, the write itself runs as the helpdesk user and AD
/// decides; in direct LDAP mode nothing runs as the helpdesk user and the helpdesk's scope rules decide, as for resets.
/// </summary>
public sealed class HelpdeskFileSecrets(IHelpdeskDirectory helpdeskDirectory, IAdminObjectDirectory objects)
{
    public const string Marker = "pwdLastSet";

    private const string Effective = "allowedAttributesEffective";

    /// <summary>Null when the change may go ahead; else why not, for the portal and the event log.</summary>
    public async Task<HelpdeskActions.Refusal?> CheckAsync(
        HelpdeskSession helpdesk, HelpdeskTarget target, bool inBrokerFiles, string what, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        ArgumentNullException.ThrowIfNull(target);
        if (!inBrokerFiles || !helpdeskDirectory.ActsAsUser)
        {
            return null;
        }

        bool? allowed;
        string? failure = null;
        try
        {
            var entry = await objects.ReadAsync(helpdesk.Account, AdminTarget.FromGuid(target.User.Summary.Id), ["objectGUID", Effective], AdminObjects.MaxValues, cancellationToken);
            allowed = entry?.Texts(Effective).Contains(Marker, StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            allowed = null;
            failure = ex.GetType().Name;
        }

        return allowed switch
        {
            true => null,
            false => new HelpdeskActions.Refusal(
                r => BrokerResponse.Fail(r.Id, AdminErrorCodes.AccessDenied,
                    $"SHIP keeps {what} in its own files here, so changing them needs the Active Directory permission to make this user change their password ({Marker}), which you don't have for them. Ask an administrator to delegate it to the helpdesk."),
                $"{what} are kept in SHIP's files and Active Directory doesn't let the helpdesk user write {Marker} on the user"),
            _ => new HelpdeskActions.Refusal(
                r => BrokerResponse.Fail(r.Id, AdminErrorCodes.AccessDenied,
                    $"SHIP couldn't read whether Active Directory lets you change this user, so it can't change their {what} right now. Try again, or ask an administrator."),
                $"{what} are kept in SHIP's files and whether the helpdesk user may write {Marker} on the user couldn't be read" +
                (failure is null ? string.Empty : ": " + failure)),
        };
    }
}
