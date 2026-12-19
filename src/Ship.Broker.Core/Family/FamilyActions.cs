using System.Globalization;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Family;

/// <summary>
/// The shared path of every change to a kid: the family gate (parent or admin), the kid read again and checked, a recent
/// sign-in where needed, the state SHIP remembers (read strictly: unreadable refuses), the change itself as the parent or
/// admin (S4U), and one audit event (7660, refusals 7661). Writes to logonHours and userAccountControl remove exactly the
/// value read and add the new one in one modify, so a change made meanwhile is never undone. State is saved before the
/// directory changes (and put back if the change fails), so SHIP never forgets an extension it has to take back; a change
/// only the state records is saved once Active Directory says the parent or admin may make it.
/// </summary>
public sealed partial class FamilyActions(
    FamilyGate gate, FamilyKids kids, IAdminObjectDirectory objects, IFamilyStore store, FamilySignal signal, ILogger<FamilyActions> logger)
{
    public const string StateUnreadableMessage = "SHIP couldn't read what it remembers about family accounts, so it changed nothing. The broker's event log has the details.";

    public const string StateNotSavedMessage = "SHIP couldn't save what it remembers about family accounts, so it changed nothing. The broker's event log has the details.";

    public FamilyGate Gate => gate;

    public FamilyKids Kids => kids;

    public IFamilyStore Store => store;

    public delegate Task<(BrokerResponse? Refusal, string Detail)> Act(FamilyChange change, CancellationToken cancellationToken);

    /// <summary>A kid as the request names it: an objectGUID only.</summary>
    public static Guid? ParseKid(string? value) => AdminTarget.Parse(value) is { ObjectGuid: { } id } ? id : null;

    public async Task<BrokerResponse> RunAsync(
        BrokerRequest request, SessionRequest? session, string? kidText, bool asAdmin, string action, bool needsRecentSignIn, Act act, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(act);
        if (ParseKid(kidText) is not { } id)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (actor, refusal) = await gate.EnterAsync(request, session, asAdmin, cancellationToken);
        if (actor is null)
        {
            return refusal!;
        }

        var policy = gate.Policy;
        var name = actor.Account.SamAccountName;
        if (gate.Zone(policy) is not { } zone)
        {
            LogRefused(logger, name, action, id.ToString("D"), "Family:TimeZone names a time zone this server doesn't know");
            return BrokerResponse.Fail(request.Id, FamilyErrorCodes.Disabled, "The family time zone in Settings isn't one this server knows.");
        }

        var (kid, refused) = await gate.KidAsync(request, actor, policy, id, action, cancellationToken);
        if (kid is null)
        {
            return refused!;
        }

        if (needsRecentSignIn && !gate.HasRecentSignIn(actor, policy))
        {
            LogRefused(logger, name, action, kid.Label, "the sign-in isn't recent enough");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.");
        }

        if (ReadState() is not { } state)
        {
            LogRefused(logger, name, action, kid.Label, "family.json can't be read");
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, StateUnreadableMessage);
        }

        var now = gate.Time.GetUtcNow();
        var before = state.ToJson();
        var change = new FamilyChange(request, actor, policy, zone, kid, state, state.For(kid.Id, kid.Sid), now, before);
        var (response, detail) = await act(change, cancellationToken);
        if (response is not null)
        {
            LogRefused(logger, name, action, kid.Label, detail);
            return response;
        }

        AuditScope.AddPrimaryTarget(kid.Id, kid.Sid);
        LogDone(logger, name, action, kid.Label, detail);
        signal.Nudge();
        var fresh = await kids.ReadAsync(kid.Id, policy, cancellationToken) ?? kid;
        return BrokerResponse.Ok(request.Id, View(fresh, state.Kids.GetValueOrDefault(kid.Id), policy, zone, gate.Time.GetUtcNow(), actor.IsAdmin));
    }

    /// <summary>The state, or null when it can't be read (logged).</summary>
    public FamilyState? ReadState()
    {
        try
        {
            return FamilyState.Parse(store.Read());
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
        {
            LogStateUnreadable(logger, ex);
            return null;
        }
    }

    /// <summary>Puts back the state as it was before a change the directory then refused (logged when even that fails).</summary>
    public void Restore(string before)
    {
        ArgumentNullException.ThrowIfNull(before);
        try
        {
            store.Write(before);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogStateNotSaved(logger, ex);
        }
    }

    /// <summary>
    /// Saves <paramref name="change"/>'s state, makes the directory change, and puts the state back as it was read
    /// (<see cref="FamilyChange.Before"/>) when the change fails. The state goes first, so SHIP never changes the directory
    /// without remembering what to put back. For a change only the state records, use <see cref="CheckThenSaveAsync"/>.
    /// </summary>
    public async Task<(BrokerResponse? Refusal, string Detail)> SaveThenAsync(FamilyChange change, Func<Task<AdminChangeOutcome>> write, string detail)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(write);
        if (!TrySave(change.State))
        {
            return (BrokerResponse.Fail(change.Request.Id, BrokerErrorCodes.BrokerError, StateNotSavedMessage), "family.json couldn't be saved");
        }

        AdminChangeOutcome outcome;
        try
        {
            outcome = await write();
        }
        catch (OperationCanceledException)
        {
            // Cancelled before the directory was asked (the directory calls don't stop once they've started), so nothing changed.
            Restore(change.Before);
            throw;
        }
        catch (Exception ex)
        {
            Restore(change.Before);
            LogWriteFailed(logger, ex, change.Actor.Account.SamAccountName, change.Kid.Label);
            throw;
        }

        if (outcome != AdminChangeOutcome.Done)
        {
            Restore(change.Before);
            return Failed(change.Request, outcome, change.Actor.IsAdmin);
        }

        return (null, detail);
    }

    /// <summary>
    /// For a change only SHIP's state records (the account is already as wanted, so Active Directory is never asked and never
    /// checks the parent's delegation): <paramref name="check"/> first, usually <see cref="MayWriteAsync"/>, and the state is
    /// saved only once it says <see cref="AdminChangeOutcome.Done"/>. So nothing the actor may not do is ever remembered, even
    /// for a moment.
    /// </summary>
    public async Task<(BrokerResponse? Refusal, string Detail)> CheckThenSaveAsync(FamilyChange change, Func<Task<AdminChangeOutcome>> check, string detail)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(check);
        var outcome = await check();
        if (outcome != AdminChangeOutcome.Done)
        {
            return Failed(change.Request, outcome, change.Actor.IsAdmin);
        }

        return TrySave(change.State)
            ? (null, detail)
            : (BrokerResponse.Fail(change.Request.Id, BrokerErrorCodes.BrokerError, StateNotSavedMessage), "family.json couldn't be saved");
    }

    /// <summary>
    /// <paramref name="change"/>'s state with the kid's logonHours set to <paramref name="desired"/> as the actor: saved
    /// first and then written (<see cref="SaveThenAsync"/>), or, when the hours are that already, saved only once Active
    /// Directory says the actor may write logonHours there (<see cref="CheckThenSaveAsync"/>).
    /// </summary>
    public Task<(BrokerResponse? Refusal, string Detail)> SaveHoursAsync(FamilyChange change, string? desired, string detail, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        var (actor, kid) = (change.Actor.Account, change.Kid);
        return HoursAre(kid, desired)
            ? CheckThenSaveAsync(change, () => MayWriteAsync(actor, kid, "logonHours", cancellationToken), detail)
            : SaveThenAsync(change, () => WriteHoursAsync(actor, kid, desired, cancellationToken), detail);
    }

    /// <summary>
    /// <paramref name="change"/>'s state with the kid's account disabled or enabled as the actor, the same way as
    /// <see cref="SaveHoursAsync"/>: when it's that already, saved only once the actor may write userAccountControl there.
    /// </summary>
    public Task<(BrokerResponse? Refusal, string Detail)> SaveDisabledAsync(FamilyChange change, bool disabled, string detail, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        var (actor, kid) = (change.Actor.Account, change.Kid);
        return kid.UserAccountControl is { } flags && ((flags & 0x2) != 0) == disabled
            ? CheckThenSaveAsync(change, () => MayWriteAsync(actor, kid, "userAccountControl", cancellationToken), detail)
            : SaveThenAsync(change, () => SetDisabledAsync(actor, kid, disabled, cancellationToken), detail);
    }

    // logonHours is readable and already allows exactly the desired hours.
    private static bool HoursAre(FamilyKidEntry kid, string? desired) =>
        !kid.LogonHoursUnreadable && kid.LogonHours == AccountRestrictions.NormalizeLogonHours(desired);

    /// <summary>Saves the state; false (logged) when it couldn't be written, or would hold more kids than it can be read with.</summary>
    public bool TrySave(FamilyState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        state.Prune();
        if (state.Kids.Count > FamilyState.MaxKids)
        {
            LogTooManyKids(logger, FamilyState.MaxKids);
            return false;
        }

        try
        {
            store.Write(state.ToJson());
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogStateNotSaved(logger, ex);
            return false;
        }
    }

    /// <summary>
    /// Sets the kid's logonHours to <paramref name="desired"/> (hex, null for any time) as <paramref name="actor"/>: the value
    /// read is removed and the new one added in one modify. When it's already that, nothing is written, but only once Active
    /// Directory says <paramref name="actor"/> may write logonHours there (see <see cref="MayWriteAsync"/>).
    /// </summary>
    public Task<AdminChangeOutcome> WriteHoursAsync(DirectoryAccount actor, FamilyKidEntry kid, string? desired, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(kid);
        if (HoursAre(kid, desired))
        {
            return MayWriteAsync(actor, kid, "logonHours", cancellationToken);
        }

        IReadOnlyList<byte[]> remove = kid.Entry.Bytes("logonHours") is { } current ? [current] : [];
        IReadOnlyList<byte[]> add = AccountRestrictions.NormalizeLogonHours(desired) is { } hex ? [Convert.FromHexString(hex)] : [];
        return objects.ModifyAsync(actor, kid.Id, [new AdminModification("logonHours", remove, add)], permissive: false, cancellationToken);
    }

    /// <summary>
    /// Sets or clears the disabled flag as <paramref name="actor"/>, swapping exactly the userAccountControl value read. When
    /// it's already that, nothing is written, but only once Active Directory says <paramref name="actor"/> may write
    /// userAccountControl there (see <see cref="MayWriteAsync"/>).
    /// </summary>
    public Task<AdminChangeOutcome> SetDisabledAsync(DirectoryAccount actor, FamilyKidEntry kid, bool disabled, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(kid);
        if (kid.UserAccountControl is not { } flags)
        {
            return Task.FromResult(AdminChangeOutcome.Failed);
        }

        var wanted = disabled ? flags | 0x2 : flags & ~0x2;
        if (wanted == flags)
        {
            return MayWriteAsync(actor, kid, "userAccountControl", cancellationToken);
        }

        return objects.ModifyAsync(actor, kid.Id,
            [new AdminModification("userAccountControl", [Text(flags)], [Text(wanted)])], permissive: false, cancellationToken);

        static byte[] Text(long value) => System.Text.Encoding.UTF8.GetBytes(value.ToString(CultureInfo.InvariantCulture));
    }

    /// <summary>
    /// For a change that only SHIP's state records (the account is already as wanted, so Active Directory is never asked and
    /// never checks the parent's delegation): <see cref="AdminChangeOutcome.Done"/> when <paramref name="actor"/> may write
    /// <paramref name="attribute"/> on the kid (allowedAttributesEffective, read as them), otherwise access denied.
    /// </summary>
    public async Task<AdminChangeOutcome> MayWriteAsync(DirectoryAccount actor, FamilyKidEntry kid, string attribute, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(kid);
        const string Effective = "allowedAttributesEffective";
        var rights = await objects.ReadAsync(actor, AdminTarget.FromGuid(kid.Id), ["objectGUID", Effective], AdminObjects.MaxValues, cancellationToken);
        return rights is not null && rights.Texts(Effective).Contains(attribute, StringComparer.OrdinalIgnoreCase)
            ? AdminChangeOutcome.Done
            : AdminChangeOutcome.AccessDenied;
    }

    /// <summary>The answer for a directory change that didn't go through, with the reason for the event log.</summary>
    public static (BrokerResponse Refusal, string Reason) Failed(BrokerRequest request, AdminChangeOutcome outcome, bool admin)
    {
        ArgumentNullException.ThrowIfNull(request);
        return outcome switch
        {
            AdminChangeOutcome.AccessDenied => (BrokerResponse.Fail(request.Id, AdminErrorCodes.AccessDenied, admin
                ? "Active Directory says you don't have permission to do that. Give parents the Family preset with Delegate control on the kids' OUs, or check your own permissions there."
                : "You don't have permission to change this account yet. Ask an administrator to set up My family for parents."), "Active Directory denied access"),
            AdminChangeOutcome.Conflict => (BrokerResponse.Fail(request.Id, AdminErrorCodes.ChangedMeanwhile, "The account changed meanwhile. Reload and try again."), "the account changed meanwhile"),
            AdminChangeOutcome.NotFound => (FamilyGate.NotFound(request), "the account disappeared"),
            AdminChangeOutcome.PasswordRejected => (BrokerResponse.Fail(request.Id, AdminErrorCodes.PasswordRejected,
                "The new password doesn't meet the password rules. Make it longer, or ask an administrator about the kids' password policy."), "the new password breaks a domain rule"),
            _ => (BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, admin
                ? "The directory couldn't make the change. The broker's event log has the details."
                : "SHIP couldn't make the change. Try again, or ask an administrator."), $"the directory reported {outcome}"),
        };
    }

    /// <summary>A kid for the pages. Parents don't get the parents' names, the raw hours or problems meant for the admin.</summary>
    public static FamilyKid View(FamilyKidEntry kid, FamilyKidState? state, FamilyPolicy policy, TimeZoneInfo zone, DateTimeOffset now, bool admin)
    {
        ArgumentNullException.ThrowIfNull(kid);
        ArgumentNullException.ThrowIfNull(policy);
        var known = state ?? new FamilyKidState { Sid = kid.Sid };
        DateTimeOffset? lastSignIn = kid.Entry.Number("lastLogonTimestamp") is { } fileTime and > 0 ? AccountRestrictions.Expires(fileTime) : null;
        var next = FamilyHours.NextChange(known, policy, zone, now);
        DateTimeOffset? extension = known.ExtensionUntil is { } until && until > now ? until : null;
        return new FamilyKid(
            kid.Id,
            kid.DisplayName,
            kid.SamAccountName,
            !kid.Disabled,
            kid.LockedOut,
            lastSignIn,
            known.Paused,
            known.AtBedtime,
            known.Mode,
            [.. known.Schedules],
            known.Bedtime,
            FamilyHours.AllowedAt(known, policy, zone, now),
            next,
            extension,
            admin ? [.. kid.Parents.Select(parent => parent.Name)] : [],
            admin ? kid.LogonHours : null,
            admin ? known.Problem : null,
            NextChangeText: LocalText(next, zone, now),
            ExtensionUntilText: LocalText(extension, zone, now),
            HoursSetElsewhere: known.Mode == FamilyHoursMode.NotManaged && (kid.LogonHours is not null || kid.LogonHoursUnreadable));
    }

    /// <summary>A moment in the schedules' time zone: "21:00" when it's today there, "Mon 07:00" otherwise.</summary>
    public static string? LocalText(DateTimeOffset? moment, TimeZoneInfo zone, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(zone);
        if (moment is not { } at)
        {
            return null;
        }

        var local = TimeZoneInfo.ConvertTime(at, zone);
        var today = TimeZoneInfo.ConvertTime(now, zone).Date;
        return local.ToString(local.Date == today ? "HH:mm" : "ddd HH:mm", CultureInfo.InvariantCulture);
    }

    [LoggerMessage(EventId = 7660, Level = LogLevel.Information, Message = "Family accounts: {Account} {Action} for {Target}{Detail}.")]
    private static partial void LogDone(ILogger logger, string account, string action, string target, string detail);

    [LoggerMessage(EventId = 7661, Level = LogLevel.Warning, Message = "Family accounts: {Account} refused ({Action}) for {Target}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string action, string target, string reason);

    [LoggerMessage(EventId = 7662, Level = LogLevel.Error, Message = "Family accounts: family.json can't be read, so nothing that needs it is done until it's fixed or deleted.")]
    private static partial void LogStateUnreadable(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 7663, Level = LogLevel.Error, Message = "Family accounts: family.json couldn't be saved.")]
    private static partial void LogStateNotSaved(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 7674, Level = LogLevel.Error, Message = "Family accounts: family.json would remember more than {Most} kids, so the change wasn't made. Set more kids' hours to any time (without bedtime) so SHIP can forget them.")]
    private static partial void LogTooManyKids(ILogger logger, int most);

    [LoggerMessage(EventId = 7664, Level = LogLevel.Error, Message = "Family accounts: {Account}'s change to {Target} failed in the directory call, so what SHIP remembers was put back.")]
    private static partial void LogWriteFailed(ILogger logger, Exception exception, string account, string target);
}
