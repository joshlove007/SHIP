using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// The one way the admin console creates an object, for the New wizards (<see cref="AdminCreateOperation"/>) and Copy on a
/// user's page (AdminCopyUserOperation): the names are checked with the broker's rights and the object is added as the
/// admin, one creation at a time so two can't both pass the check. A user is added disabled, then gets its password, then
/// its final flags; if a step after the add fails, the object is deleted again rather than left half made. Groups are
/// joined last, each on its own, like the Member of tab. The callers check everything they're given first, and a new
/// user's password against SHIP's password rules with <see cref="CheckPasswordAsync"/> before anything is created.
/// Events 7250 to 7257 (never a password or an attribute value).
/// </summary>
public sealed partial class AdminObjectCreation(
    AdminObjectActions actions, AdminObjects objects, IAdminCreateDirectory directory, IAdminAccountDirectory accounts,
    AdminPasswordScreen passwords, AppAccountGuard appAccounts, ILogger<AdminObjectCreation> logger) : IDisposable
{
    private const string FailedMessage = "The directory couldn't create it. The broker's event log has the details.";

    // One creation at a time, whichever operation asks: the uniqueness check and the add must not interleave.
    private readonly SemaphoreSlim _serial = new(1, 1);

    public void Dispose() => _serial.Dispose();

    /// <summary>A new user's first password and the flags it ends up with. Never logged.</summary>
    public sealed record UserStart(string Password, int FinalFlags, bool MustChangePassword)
    {
        public override string ToString() => $"{nameof(UserStart)} {{ FinalFlags = {FinalFlags}, MustChangePassword = {MustChangePassword} }}";
    }

    /// <summary>The new object's objectGUID, or the response that says why there's none.</summary>
    public sealed record Added(Guid? Id, BrokerResponse? Failure);

    /// <summary>
    /// A new user's first password against SHIP's password rules, as for an admin reset (<see cref="AdminPasswordScreen"/>):
    /// null when it may be used, otherwise the refusal or warning (logged as event 7251).
    /// </summary>
    public async Task<BrokerResponse?> CheckPasswordAsync(
        BrokerRequest request, AdminSession admin, string what, PasswordOwner owner, string password, string flow, IReadOnlyList<string>? accept, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        if (await passwords.CheckAsync(admin.Account.SamAccountName, owner, password, $"{flow} by {admin.Account.SamAccountName}", accept, cancellationToken) is not { } refusal)
        {
            return null;
        }

        LogRefused(logger, admin.Account.SamAccountName, what, refusal.Reason);
        return refusal.Respond(request);
    }

    /// <summary>
    /// Checks the names with the broker's rights and adds the object as the admin. <paramref name="what"/> names it in
    /// events and messages ("user Carl Copy").
    /// </summary>
    public async Task<Added> AddAsync(
        BrokerRequest request, AdminSession admin, AdminNewObjectKind kind, AdminNewEntry entry, AdminNameQuery names, string what, string displayName, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(names);
        var container = AdminDirectoryText.ContainerPath(entry.DistinguishedName);
        Added Refuse(string code, string message, string reason) => new(null, this.Refuse(request, admin, what, code, message, reason));

        await _serial.WaitAsync(cancellationToken);
        try
        {
            var clashes = await directory.FindNameClashesAsync(names, cancellationToken);
            if (clashes.Count > 0)
            {
                var taken = string.Join(" ", clashes.Order().Select(field => AdminNameCheckOperation.Message(kind, field)));
                return Refuse(AdminCreateErrorCodes.NameTaken, taken, $"names already in use: {string.Join(", ", clashes.Order())}");
            }

            AdminAddResult added;
            try
            {
                added = await directory.AddAsync(admin.Account, entry, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The add may have reached the directory even though no answer came back; nothing marks it as this one, so
                // it's left for the admin to look at rather than deleted on a guess.
                LogAddFailed(logger, ex, admin.Account.SamAccountName, what, container);
                return new Added(null, BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError,
                    $"SHIP didn't get a clear answer from the directory. Check whether {displayName} was created in {container} before trying again."));
            }

            switch (added.Outcome)
            {
                case AdminAddOutcome.Created when added.Id is { } id:
                    // From here on the request is about the new object first, for New and Copy alike.
                    Operations.AuditScope.AddPrimaryTarget(id, null);
                    return new Added(id, null);
                case AdminAddOutcome.Created:
                    LogLeftBehind(logger, null, admin.Account.SamAccountName, entry.DistinguishedName);
                    return new Added(null, BrokerResponse.Fail(request.Id, AdminCreateErrorCodes.LeftBehind,
                        $"{displayName} was created in {container}, but SHIP couldn't read it back to finish it. Check it, or delete it in ADUC."));
                case AdminAddOutcome.AlreadyExists:
                    return Refuse(AdminCreateErrorCodes.NameTaken, "Something with one of these names was created meanwhile. Choose other names.", "Active Directory says a name is already in use");
                case AdminAddOutcome.AccessDenied:
                    return Refuse(AdminErrorCodes.AccessDenied, "Active Directory says you don't have permission to create that here.", "Active Directory denied access");
                case AdminAddOutcome.ParentNotFound:
                    return Refuse(AdminErrorCodes.NotFound, "That container doesn't exist anymore.", "the container disappeared");
                case AdminAddOutcome.ValueRejected:
                    return Refuse(AdminErrorCodes.ValueRejected, "Active Directory refused one of the values. Check the names and try again.", "Active Directory refused a value");
                default:
                    return Refuse(BrokerErrorCodes.BrokerError, FailedMessage, "the directory reported an error");
            }
        }
        finally
        {
            _serial.Release();
        }
    }

    /// <summary>
    /// The steps after the add: a user's password and final flags, or an OU's protection. No failure when they all worked;
    /// otherwise the object is deleted again and the response says why. Protection that was written but couldn't be read back
    /// to check it keeps the object, flagged so the admin is told. These don't stop when the portal gives up.
    /// </summary>
    public async Task<(BrokerResponse? Failed, bool ProtectionUnverified)> FinishAsync(BrokerRequest request, AdminSession admin, Guid id, string dn, string what, UserStart? user, bool protect)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        var name = admin.Account.SamAccountName;
        try
        {
            AdminChangeOutcome outcome;
            string step;
            // The new user exists from the add on; its password, the permission check and its flags are done under the
            // directory write lock, like a reset: "User cannot change password" can't be turned on between the check and the write.
            if (user is not null)
            {
                step = "setting the password";
                outcome = await directory.SetPasswordAsync(admin.Account, id, user.Password, CancellationToken.None);
                if (outcome == AdminChangeOutcome.PasswordRejected)
                {
                    LogPasswordRejected(logger, name, what);
                    return (await UndoAsync(request, admin, id, dn, AdminErrorCodes.PasswordRejected,
                        "The domain didn't accept that password, so the user wasn't created. Make it longer or more complex, or generate one."), false);
                }

                // Permissions it inherits where it was created may deny changing the password: then it couldn't sign in.
                if (outcome == AdminChangeOutcome.Done && user.MustChangePassword &&
                    await PasswordChangeAllowed.MayChangeAsync(accounts, admin.Account, id, CancellationToken.None) != true)
                {
                    LogFinishFailed(logger, null, name, what, "the new user may not be allowed to change their password, so must change can't apply");
                    return (await UndoAsync(request, admin, id, dn, AdminErrorCodes.MustChangeNotPossible,
                        "The new user might not be allowed to change their password (the permissions it gets where it was created deny it, or SHIP couldn't read them), so they couldn't sign in having to change it. It was removed again; create it without \"must change password\", or check that OU's permissions."), false);
                }

                if (outcome == AdminChangeOutcome.Done)
                {
                    step = "setting the account options";
                    outcome = await directory.FinishUserAsync(admin.Account, id, AdminNewObjects.NewUserFlags, user.FinalFlags, user.MustChangePassword, CancellationToken.None);
                }
            }
            else if (protect)
            {
                step = "protecting it from accidental deletion";
                outcome = await directory.ProtectFromDeletionAsync(admin.Account, id, CancellationToken.None);
            }
            else
            {
                return (null, false);
            }

            // Protection that was written but couldn't be read back is still there: the object isn't removed again for it.
            if (outcome is AdminChangeOutcome.Done or AdminChangeOutcome.Unverified)
            {
                return (null, outcome == AdminChangeOutcome.Unverified);
            }

            LogFinishFailed(logger, null, name, what, $"{step} failed ({outcome})");
            return (await UndoAsync(request, admin, id, dn, outcome == AdminChangeOutcome.AccessDenied ? AdminErrorCodes.AccessDenied : BrokerErrorCodes.BrokerError,
                outcome == AdminChangeOutcome.AccessDenied
                    ? $"Active Directory didn't let you finish it ({step}), so it was removed again."
                    : $"Something went wrong while {step}, so it was removed again. The broker's event log has the details."), false);
        }
        catch (Exception ex)
        {
            LogFinishFailed(logger, ex, name, what, "a step after creating it failed");
            return (await UndoAsync(request, admin, id, dn, BrokerErrorCodes.BrokerError, "Something went wrong after it was created, so it was removed again. The broker's event log has the details."), false);
        }
    }

    /// <summary>
    /// Adds the new object <paramref name="id"/> (by DN) to each group, as the admin, each in its own change (events 7101 and 7102). The object
    /// exists by now, so a group that fails, even with an error, is reported on its own and never fails the creation.
    /// </summary>
    public async Task<List<AdminMembershipOutcome>> JoinGroupsAsync(BrokerRequest request, AdminSession admin, Guid id, string dn, string name, IReadOnlyList<AdminObjectState> groups)
    {
        ArgumentNullException.ThrowIfNull(groups);
        var outcomes = new List<AdminMembershipOutcome>();
        var memberDn = new[] { System.Text.Encoding.UTF8.GetBytes(dn) };
        foreach (var group in groups)
        {
            // Each join names the new object and that group, not the other groups.
            using var focus = Operations.AuditScope.Focus([(id, null), (group.Id, group.Details.Sid)]);
            var join = $"add to group ({name})";
            if (await appAccounts.JoinProblemAsync(group.Id, dn, CancellationToken.None) is { } problem)
            {
                var kept = actions.Refuse(request, admin, join, group, AdminErrorCodes.WrongKind, problem, "only the app accounts may join the app readers group");
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, kept.ErrorCode, kept.ErrorMessage));
                continue;
            }

            AdminChangeOutcome outcome;
            try
            {
                outcome = await actions.ApplyAsync(admin, join, group,
                    () => objects.Directory.ModifyAsync(admin.Account, group.Id, [new AdminModification("member", [], memberDn)], permissive: true, CancellationToken.None));
            }
#pragma warning disable CA1031 // The object exists; one group's error (logged as event 7102 by ApplyAsync) is reported, not thrown.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                LogJoinFailed(logger, ex, admin.Account.SamAccountName, name, group.Label);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, BrokerErrorCodes.BrokerError,
                    "The directory couldn't add it to this group. The broker's event log has the details."));
                continue;
            }

            if (outcome == AdminChangeOutcome.Done)
            {
                actions.Done(admin, join, group);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, true));
            }
            else
            {
                var refused = actions.Failed(request, admin, join, group, outcome);
                outcomes.Add(new AdminMembershipOutcome(group.Id, group.Details.Summary.Name, false, refused.ErrorCode, refused.ErrorMessage));
            }
        }

        return outcomes;
    }

    /// <summary>
    /// The new object as the admin sees it now, for the answer; null when it can't be read (the creation stands either way,
    /// so an error here is logged rather than thrown).
    /// </summary>
    public async Task<AdminObjectSummary?> ReadCreatedAsync(AdminSession admin, Guid id)
    {
        ArgumentNullException.ThrowIfNull(admin);
        try
        {
            return (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), CancellationToken.None))?.Details.Summary;
        }
#pragma warning disable CA1031 // Only for the answer's summary: the object was created and the caller describes it from what it sent.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogReadBackFailed(logger, ex, admin.Account.SamAccountName, id);
            return null;
        }
    }

    /// <summary>
    /// After the groups are joined: a new user who must change their password at next sign-in may now be denied changing
    /// it through a group they joined, and then couldn't sign in, so it's removed again. Null when that's not the case.
    /// </summary>
    public async Task<BrokerResponse?> CheckAfterGroupsAsync(BrokerRequest request, AdminSession admin, Guid id, string dn, string what, UserStart? user)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        if (user is not { MustChangePassword: true })
        {
            return null;
        }

        if (await PasswordChangeAllowed.MayChangeAsync(accounts, admin.Account, id, CancellationToken.None) == true)
        {
            return null;
        }

        LogFinishFailed(logger, null, admin.Account.SamAccountName, what, "after joining its groups the new user may not be allowed to change their password, so must change can't apply");
        return await UndoAsync(request, admin, id, dn, AdminErrorCodes.MustChangeNotPossible,
            "The new user might not be allowed to change their password once in the groups you chose (one of them denies it, or SHIP couldn't read their permissions), so they couldn't sign in having to change it. It was removed again; create it without \"must change password\", or leave out that group.");
    }

    /// <summary>Records a finished creation (event 7250). <paramref name="details"/> is empty or starts with " (".</summary>
    public void Created(AdminSession admin, string kind, string name, Guid id, string container, string details)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogCreated(logger, admin.Account.SamAccountName, kind, name, id, container, details);
    }

    /// <summary>A refusal to create <paramref name="what"/>, logged as event 7251.</summary>
    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string what, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, what, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    private async Task<BrokerResponse> UndoAsync(BrokerRequest request, AdminSession admin, Guid id, string dn, string code, string message)
    {
        try
        {
            if (await directory.DeleteAsync(admin.Account, id, CancellationToken.None) is AdminChangeOutcome.Done or AdminChangeOutcome.NotFound)
            {
                return BrokerResponse.Fail(request.Id, code, message);
            }
        }
        catch (Exception ex)
        {
            LogLeftBehind(logger, ex, admin.Account.SamAccountName, dn);
            return BrokerResponse.Fail(request.Id, AdminCreateErrorCodes.LeftBehind, LeftBehindMessage(dn));
        }

        LogLeftBehind(logger, null, admin.Account.SamAccountName, dn);
        return BrokerResponse.Fail(request.Id, AdminCreateErrorCodes.LeftBehind, LeftBehindMessage(dn));
    }

    private static string LeftBehindMessage(string dn) =>
        $"It was created but couldn't be finished, and SHIP couldn't remove it again. Delete {dn} in ADUC, then try again.";

    [LoggerMessage(EventId = 7250, Level = LogLevel.Information, Message = "Admin {Admin} created {Kind} {Name} ({Id}) in {Container}{Details}.")]
    private static partial void LogCreated(ILogger logger, string admin, string kind, string name, Guid id, string container, string details);

    [LoggerMessage(EventId = 7251, Level = LogLevel.Warning, Message = "Admin {Admin}: creating {What} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string what, string reason);

    [LoggerMessage(EventId = 7253, Level = LogLevel.Warning, Message = "Admin {Admin}: creating {What} refused: the domain rejected the password. It was removed again.")]
    private static partial void LogPasswordRejected(ILogger logger, string admin, string what);

    [LoggerMessage(EventId = 7254, Level = LogLevel.Error, Message = "Admin {Admin}: creating {What} failed after it was created ({Reason}); removing it.")]
    private static partial void LogFinishFailed(ILogger logger, Exception? exception, string admin, string what, string reason);

    [LoggerMessage(EventId = 7255, Level = LogLevel.Critical, Message = "Admin {Admin}: {DistinguishedName} was created but couldn't be finished or removed. Delete it by hand.")]
    private static partial void LogLeftBehind(ILogger logger, Exception? exception, string admin, string distinguishedName);

    [LoggerMessage(EventId = 7259, Level = LogLevel.Warning, Message = "Admin {Admin}: object {Id} was created, but reading it back for the answer failed.")]
    private static partial void LogReadBackFailed(ILogger logger, Exception exception, string admin, Guid id);

    [LoggerMessage(EventId = 7260, Level = LogLevel.Error, Message = "Admin {Admin}: {Name} was created but adding it to {Group} failed with an error.")]
    private static partial void LogJoinFailed(ILogger logger, Exception exception, string admin, string name, string group);

    [LoggerMessage(EventId = 7257, Level = LogLevel.Error, Message = "Admin {Admin}: creating {What} in {Container} got no clear answer from the directory; it may or may not exist.")]
    private static partial void LogAddFailed(ILogger logger, Exception exception, string admin, string what, string container);
}
