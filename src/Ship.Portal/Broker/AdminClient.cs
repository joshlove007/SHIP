using System.Collections.Concurrent;
using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Embedding;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for the directory admin console. The broker checks admin rights on every call; the cached capabilities here only
/// decide what the portal shows (the app bar link, the console pages). Scoped (one per request or circuit), so every call
/// carries the browser's address (<see cref="ClientAddress.Verified"/>) for the broker's <c>Admin:AllowedNetworks</c> check.
/// </summary>
internal sealed class AdminClient(
    BrokerClient broker, Profile.EnrolledAuthenticators enrolled, AdminCapabilitiesCache cache, ClientAddress address, SessionRevocations revocations,
    TimeProvider timeProvider, DockChanges changes)
{
    private static readonly TimeSpan CapabilitiesCacheTime = TimeSpan.FromMinutes(1);

    // The broker reads the Security logs for up to 30 seconds and waits up to 35 (less when this request would run out first).
    private static readonly TimeSpan LockoutSearchTimeout = TimeSpan.FromSeconds(60);
    private const int MaxCachedSessions = 1000;

    private ConcurrentDictionary<string, (DateTimeOffset Fetched, string? Address, AdminCapabilities Value)> _capabilities => cache.Items;

    /// <summary>What this session may do in the console, cached briefly per portal session and address.</summary>
    public async Task<BrokerResult<AdminCapabilities>> GetCapabilitiesAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var key = user.FindFirstValue(ShipClaims.PortalSession);
        if (user.Identity?.IsAuthenticated != true || string.IsNullOrEmpty(key))
        {
            return new BrokerResult<AdminCapabilities>(null, BrokerErrorCodes.InvalidSession, null);
        }

        var now = timeProvider.GetUtcNow();
        if (_capabilities.TryGetValue(key, out var cached) && now - cached.Fetched < CapabilitiesCacheTime &&
            string.Equals(cached.Address, address.Verified, StringComparison.Ordinal))
        {
            return new BrokerResult<AdminCapabilities>(cached.Value, null, null);
        }

        return await FetchAsync(user, key, cancellationToken);
    }

    /// <summary>
    /// Asks the broker now, bypassing the cache, for decisions the portal makes itself (portal settings, unpairing): only a
    /// current admin who signed in recently passes. With <paramref name="alwaysAsks"/>, for changes to who SHIP trusts (the
    /// directory connection, the paired broker, portals), the "who SHIP trusts" group of "Confirm it's you" decides. From a
    /// click in a frame it also takes that click's guard pass, refusing with <see cref="Embedding.FrameGuard.Refused"/> without one.
    /// With <paramref name="hostTrust"/>, for changes to which portals may show SHIP, only a new step-up passes (Dock 1.6 §12.2),
    /// whatever the choices say. With <paramref name="fresh"/> (approving a portal), a broker without new step-ups needs its
    /// <see cref="AdminCapabilities.ProofUntil"/>: the sign-in itself, never looser than the other. A broker with neither
    /// refuses with <see cref="BrokerTooOld"/>, and a Microsoft sign-in without its time with <see cref="SignInTimeMissing"/>,
    /// since signing in again helps with neither.
    /// </summary>
    public async Task<(bool Allowed, string? ErrorCode)> AuthorizeChangeAsync(ClaimsPrincipal user, CancellationToken cancellationToken, bool alwaysAsks = false,
        bool fresh = false, bool hostTrust = false)
    {
        var key = user.FindFirstValue(ShipClaims.PortalSession);
        if (user.Identity?.IsAuthenticated != true || string.IsNullOrEmpty(key))
        {
            return (false, BrokerErrorCodes.InvalidSession);
        }

        // A change the portal makes itself never reaches the broker as a change, so BrokerClient can't ask for the click
        // guard's pass: from a click in a frame, it's asked for here (Dock 1.6 §12.2). Reading capabilities needs none.
        if (Embedding.FrameGuard.Of is { Framed: true } guard && !await guard.TakeAsync())
        {
            return (false, Embedding.FrameGuard.Refused);
        }

        // Straight to the broker, never through the cache: forgetting first isn't enough, since a request running meanwhile
        // could put an older answer back before this one reads it.
        var result = await FetchAsync(user, key, cancellationToken);
        return result.Value switch
        {
            null => (false, result.ErrorCode),
            { OutsideAllowedNetworks: true } => (false, AdminErrorCodes.OutsideAllowedNetworks),
            { IsAdmin: false } => (false, AdminErrorCodes.NotAdmin),
            { } value => Decide(value, alwaysAsks, fresh, hostTrust, timeProvider.GetUtcNow()),
        };
    }

    // The answer for an admin on an allowed network: whether this sign-in is recent enough for the change.
    internal static (bool Allowed, string? ErrorCode) Decide(AdminCapabilities value, bool alwaysAsks, bool fresh, bool hostTrust, DateTimeOffset now)
    {
        // Which portals may show SHIP: a new step-up for each change, whatever the choices say (Dock 1.6 §12.2). The broker
        // checks it again, and uses it up, when the change is saved. It's at least as strict as a fresh sign-in.
        if (hostTrust && value.NewStepUpOffered)
        {
            return value.NewStepUpUntil is { } step && step > now ? (true, null)
                : (false, fresh && NoSignInTime(value) ? SignInTimeMissing : AdminErrorCodes.ReauthenticationRequired);
        }

        // Approving a portal needs the sign-in itself to be fresh; a broker that can't say so is refused, with why, since
        // signing in again wouldn't help.
        if (fresh && value.ProofUntil is null)
        {
            return (false, !value.ProofOffered ? BrokerTooOld : NoSignInTime(value) ? SignInTimeMissing : AdminErrorCodes.ReauthenticationRequired);
        }

        return RecentUntil(value, alwaysAsks, fresh) is { } until && until > now ? (true, null) : (false, AdminErrorCodes.ReauthenticationRequired);
    }

    // This session's own sign-in time isn't known (its ProofUntil is null) and Microsoft is leaving it out. The broker-wide
    // flag alone says only that some recent Microsoft token had no auth_time, maybe someone else's.
    private static bool NoSignInTime(AdminCapabilities value) => value.MicrosoftSignInTimeMissing && value.ProofOffered && value.ProofUntil is null;

    /// <summary>The broker is older than the portal and can't tell a fresh sign-in apart: signing in again won't help.</summary>
    public const string BrokerTooOld = "portal.broker_too_old";

    /// <summary>Microsoft doesn't send the sign-in time, so no sign-in counts as fresh: signing in again won't help.</summary>
    public const string SignInTimeMissing = "portal.signin_time_missing";

    // Until when the session counts as recently signed in for this change (null: not at all).
    internal static DateTimeOffset? RecentUntil(AdminCapabilities value, bool alwaysAsks, bool fresh)
    {
        var asked = !alwaysAsks ? value.RecentSignInUntil
            : value.ByGroup ? value.TrustRecentSignInUntil
            : value.FreshSignInNotAsked ? value.StrictRecentSignInUntil : value.RecentSignInUntil;
        if (!fresh)
        {
            return asked;
        }

        // The sign-in itself, whatever the "Confirm it's you" choices say; a broker that doesn't say asks for a sign-in.
        return asked is { } a && value.ProofUntil is { } b ? (a < b ? a : b) : null;
    }

    /// <summary>Drops the cached capabilities, for example after the broker said the user is no longer an admin.</summary>
    public void Forget(ClaimsPrincipal user)
    {
        if (user.FindFirstValue(ShipClaims.PortalSession) is { } key)
        {
            _capabilities.TryRemove(key, out _);
        }
    }

    public Task<BrokerResult<AdminUserSearchResult>> SearchUsersAsync(ClaimsPrincipal user, string? query, int page, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserSearchResult>(AdminOperations.SearchUsers, new AdminUserSearchRequest(Session(user), query, page), cancellationToken);

    public Task<BrokerResult<AdminUserDetails>> GetUserAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserDetails>(AdminOperations.GetUser, new AdminUserRequest(Session(user), Target(id)), cancellationToken);

    /// <summary>
    /// Resets the user's password. Once it may be set (done, only partly applied, or the broker's answer lost), their SHIP
    /// sessions end: the account as the broker named it, or else <paramref name="target"/> as the page showed it.
    /// </summary>
    public async Task<BrokerResult<AdminUserDetails>> ResetPasswordAsync(
        ClaimsPrincipal user, AdminUserSummary target, string newPassword, bool mustChangeAtNextSignIn, bool unlock, IReadOnlyList<string>? acceptProblems,
        CancellationToken cancellationToken, bool notify = false)
    {
        ArgumentNullException.ThrowIfNull(target);
        var result = await broker.CallAsync<AdminUserDetails>(
            AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(Session(user), Target(target.Id), newPassword, mustChangeAtNextSignIn, unlock, acceptProblems, notify),
            cancellationToken);
        var reset = result.Value?.Summary ??
                    (result.ErrorCode is AdminErrorCodes.PartiallyApplied or BrokerErrorCodes.Unavailable or BrokerErrorCodes.BrokerError ? target : null);
        if (reset is not null && reset.Id == target.Id)
        {
            revocations.PasswordResetByAdmin(user, reset.Sid, reset.SamAccountName);
        }

        // Unlike the sessions, the hint waits for a save known to have committed.
        if (Committed(result))
        {
            changes.User(target.Id);
        }

        return result;
    }

    /// <summary>
    /// Signs the user out of SHIP everywhere: the broker checks the admin may act on them and records it, then every session
    /// of the account its answer names ends (the admin's own too when it's their own account).
    /// </summary>
    public async Task<BrokerResult<AdminUserDetails>> SignOutSessionsAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<AdminUserDetails>(AdminOperations.SignOutSessions, new AdminUserRequest(Session(user), Target(id)), cancellationToken);
        if (result.Value is { } target && target.Summary.Id == id)
        {
            revocations.SignOutByAdmin(user, target.Summary.Sid, target.Summary.SamAccountName);
        }

        return result;
    }

    /// <summary>The rules a new password for this user must meet, and where a reset notice would go.</summary>
    public Task<BrokerResult<AdminPasswordRules>> GetPasswordRulesAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPasswordRules>(AdminAccountOperations.PasswordRules, new AdminUserRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminAccountTab>> GetAccountAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminAccountTab>(AdminAccountOperations.Get, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminAccountTab>> ChangeAccountAsync(
        ClaimsPrincipal user, Guid id, AdminAccountState seen, AdminAccountState wanted, bool confirmSelfLockout, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminAccountTab>(AdminAccountOperations.Change, new AdminAccountChangeRequest(Session(user), Target(id), seen, wanted, confirmSelfLockout), cancellationToken),
            _ => changes.User(id));

    public Task<BrokerResult<AdminOrganizationTab>> GetOrganizationAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminOrganizationTab>(AdminAccountOperations.GetOrganization, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminOrganizationTab>> ChangeOrganizationAsync(ClaimsPrincipal user, Guid id, IReadOnlyList<AdminAttributeEdit> edits, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminOrganizationTab>(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(Session(user), Target(id), edits), cancellationToken),
            _ => changes.User(id));

    public Task<BrokerResult<AdminUserDetails>> UnlockAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminUserDetails>(AdminOperations.Unlock, new AdminUserRequest(Session(user), Target(id)), cancellationToken), _ => changes.User(id));

    /// <summary>"This is a person" (true), "Not a person" (false) or SHIP's own rules (null), for what the directory feed tells apps.</summary>
    public Task<BrokerResult<AdminUserDetails>> SetPersonKindAsync(ClaimsPrincipal user, Guid id, bool? person, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminUserDetails>(AdminOperations.SetPersonKind, new AdminPersonKindRequest(Session(user), Target(id), person), cancellationToken), _ => changes.User(id));

    public Task<BrokerResult<AdminUserDetails>> SetEnabledAsync(ClaimsPrincipal user, Guid id, bool enabled, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminUserDetails>(AdminOperations.SetEnabled, new AdminSetEnabledRequest(Session(user), Target(id), enabled), cancellationToken), _ => changes.User(id));

    /// <summary>Accounts waiting for approval (self-registration).</summary>
    public Task<BrokerResult<AdminPendingRegistrationList>> ListPendingRegistrationsAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPendingRegistrationList>(AdminRegistrationOperations.List, new AdminPendingRegistrationsRequest(Session(user)), cancellationToken);

    public Task<BrokerResult<AdminUserDetails>> DecideRegistrationAsync(ClaimsPrincipal user, Guid account, bool approve, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminUserDetails>(AdminRegistrationOperations.Decide, new AdminRegistrationDecisionRequest(Session(user), account, approve), cancellationToken), _ => changes.User(account));

    public Task<BrokerResult<AdminUserDetails>> ClearQuestionsAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminUserDetails>(AdminOperations.ClearQuestions, new AdminUserRequest(Session(user), Target(id)), cancellationToken), _ => changes.User(id));

    /// <summary>One level of the tree (or a container's contents); <paramref name="parent"/> null is the domain.</summary>
    public Task<BrokerResult<AdminObjectList>> GetChildrenAsync(
        ClaimsPrincipal user, Guid? parent, bool containersOnly, bool advanced, string? query, int page, int pageSize, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectList>(AdminObjectOperations.Children,
            new AdminChildrenRequest(Session(user), parent is { } id ? Target(id) : null, containersOnly, advanced, query, page, pageSize), cancellationToken);

    /// <summary>Objects of one kind across the domain by name; <paramref name="advanced"/> off leaves out what ADUC only shows with Advanced Features.</summary>
    public Task<BrokerResult<AdminObjectList>> SearchObjectsAsync(
        ClaimsPrincipal user, string? query, AdminObjectFilter filter, int page, CancellationToken cancellationToken, int pageSize = AdminObjectSearchRequest.DefaultPageSize, bool advanced = true) =>
        broker.CallAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(Session(user), query, filter, page, pageSize, advanced), cancellationToken);

    public Task<BrokerResult<AdminObjectDetails>> GetObjectAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminObjectList>> GetMembersAsync(ClaimsPrincipal user, Guid group, string? query, int page, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectList>(AdminObjectOperations.Members, new AdminMembersRequest(Session(user), Target(group), query, page), cancellationToken);

    public Task<BrokerResult<AdminMembershipChangeResult>> ChangeMembershipAsync(
        ClaimsPrincipal user, IEnumerable<Guid> groups, IEnumerable<Guid> members, bool add, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminMembershipChangeResult>(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(Session(user), [.. groups.Select(Target)], [.. members.Select(Target)], add), cancellationToken),
            result => { if (result?.Groups.FirstOrDefault(group => group.Done || group.PartlyDone) is { } changed) { changes.Group(changed.Group); } });

    public Task<BrokerResult<AdminObjectDetails>> SetComputerEnabledAsync(ClaimsPrincipal user, Guid id, bool enabled, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectDetails>(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(Session(user), Target(id), enabled), cancellationToken);

    public Task<BrokerResult<AdminAttributeSheet>> GetAttributesAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminAttributeSheet>(AdminObjectOperations.Attributes, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminAttributeSheet>> ChangeAttributesAsync(
        ClaimsPrincipal user, Guid id, IReadOnlyList<AdminAttributeEdit> edits, bool confirmSelfLockout, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminAttributeSheet>(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(Session(user), Target(id), edits, confirmSelfLockout), cancellationToken),
            sheet => { if (sheet is not null) { changes.Object(sheet.Target.Kind, id); } else { changes.User(id); } });

    public Task<BrokerResult<AdminOffboardPreview>> PreviewOffboardAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminOffboardPreview>(AdminOffboardOperations.Preview, new AdminUserRequest(Session(user), Target(id)), cancellationToken);

    /// <summary>
    /// Offboards or locks down the account, then signs it out of SHIP everywhere. Signed out too when the answer is lost,
    /// since it may have been done. Each step is a directory change, so this waits longer than one change does.
    /// </summary>
    public async Task<BrokerResult<AdminOffboardResult>> OffboardAsync(
        ClaimsPrincipal user, AdminUserSummary account, bool removeGroups, Guid? moveTo, IReadOnlyList<Guid> shown, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<AdminOffboardResult>(AdminOffboardOperations.Apply,
            new AdminOffboardRequest(Session(user), Target(account.Id), removeGroups, moveTo?.ToString("D"), shown), cancellationToken, ReplayGuard.MaxRequestLifetime);
        if (result.Value is { } done)
        {
            revocations.SignOutByAdmin(user, done.Sid, done.SamAccountName);
            // One hint for the whole run: the host's read finds the groups and the move.
            changes.User(account.Id);
            if (done.Steps.Any(step => step is { Step: AdminOffboardSteps.Authenticator, Done: true }))
            {
                enrolled.Removed(done.Sid);
            }
        }
        else if (result.ErrorCode is BrokerErrorCodes.BrokerError or BrokerErrorCodes.Unavailable)
        {
            revocations.SignOutByAdmin(user, account.Sid, account.SamAccountName);
        }

        return result;
    }

    public Task<BrokerResult<AdminOffboardResult>> RestoreGroupsAsync(ClaimsPrincipal user, Guid id, IReadOnlyList<Guid> shown, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminOffboardResult>(AdminOffboardOperations.Restore, new AdminOffboardRestoreRequest(Session(user), Target(id), shown), cancellationToken,
                ReplayGuard.MaxRequestLifetime),
            result => { if (result?.Steps.Any(step => step is { Step: AdminOffboardSteps.Groups, Done: true }) == true) { changes.User(id); } });

    public Task<BrokerResult<AdminInviteResult>> InviteAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminInviteResult>(AdminInviteOperations.Create, new AdminUserRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminInviteCancelResult>> CancelInviteAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminInviteCancelResult>(AdminInviteOperations.Cancel, new AdminUserRequest(Session(user), Target(id)), cancellationToken);

    public async Task<BrokerResult<AdminUserDetails>> ResetAuthenticatorAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<AdminUserDetails>(AdminOperations.ResetAuthenticator, new AdminUserRequest(Session(user), Target(id)), cancellationToken);
        if (result.Value is { } details)
        {
            enrolled.Removed(details.Summary.Sid);
        }

        if (Committed(result))
        {
            changes.User(id);
        }

        return result;
    }

    public async Task<BrokerResult<AdminUserDetails>> RemovePasskeysAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<AdminUserDetails>(AdminOperations.RemovePasskeys, new AdminUserRequest(Session(user), Target(id)), cancellationToken);
        if (Committed(result))
        {
            changes.User(id);
        }

        return result;
    }

    public Task<BrokerResult<AdminLapsStatus>> GetLapsAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLapsStatus>(AdminSecretOperations.Laps, new AdminObjectRequest(Session(user), Target(computer)), cancellationToken);

    /// <summary>The LAPS password, for showing it once; callers keep it only while it's on screen.</summary>
    public Task<BrokerResult<AdminLapsPassword>> RevealLapsAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLapsPassword>(AdminSecretOperations.RevealLaps, new AdminObjectRequest(Session(user), Target(computer)), cancellationToken);

    public Task<BrokerResult<AdminLapsStatus>> ExpireLapsAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLapsStatus>(AdminSecretOperations.ExpireLaps, new AdminObjectRequest(Session(user), Target(computer)), cancellationToken);

    public Task<BrokerResult<AdminBitLockerKeyList>> GetBitLockerKeysAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBitLockerKeyList>(AdminSecretOperations.BitLockerKeys, new AdminObjectRequest(Session(user), Target(computer)), cancellationToken);

    /// <summary>A BitLocker recovery password, for showing it once; callers keep it only while it's on screen.</summary>
    public Task<BrokerResult<AdminBitLockerPassword>> RevealBitLockerAsync(ClaimsPrincipal user, Guid computer, Guid key, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBitLockerPassword>(AdminSecretOperations.RevealBitLocker,
            new AdminBitLockerKeyRequest(Session(user), Target(computer), Target(key)), cancellationToken);

    public Task<BrokerResult<AdminBitLockerKeyList>> FindBitLockerKeysAsync(ClaimsPrincipal user, string keyId, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBitLockerKeyList>(AdminSecretOperations.FindBitLocker, new AdminBitLockerSearchRequest(Session(user), keyId), cancellationToken);

    /// <summary>What the New wizard offers for <paramref name="kind"/>, and whether <paramref name="parent"/> can hold it.</summary>
    public Task<BrokerResult<AdminCreateOptions>> GetCreateOptionsAsync(ClaimsPrincipal user, AdminNewObjectKind kind, Guid? parent, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminCreateOptions>(AdminCreateOperations.Options,
            new AdminCreateOptionsRequest(Session(user), kind, parent is { } id ? Target(id) : null), cancellationToken);

    public Task<BrokerResult<AdminNameCheck>> CheckNamesAsync(
        ClaimsPrincipal user, AdminNewObjectKind kind, Guid? parent, string? name, string? samAccountName, string? userPrincipalName, string? mail, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminNameCheck>(AdminCreateOperations.CheckNames,
            new AdminNameCheckRequest(Session(user), kind, parent is { } id ? Target(id) : null, name, samAccountName, userPrincipalName, mail), cancellationToken);

    /// <summary>The app accounts OU and group the broker has recorded.</summary>
    public Task<BrokerResult<AppAccountObjects>> GetAppAccountsAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AppAccountObjects>(AppAccountOperations.Get, Session(user), cancellationToken);

    /// <summary>Creates the object; <paramref name="request"/>'s session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminCreateResult>> CreateAsync(ClaimsPrincipal user, AdminCreateRequest request, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminCreateResult>(AdminCreateOperations.Create, request with { Session = Session(user) }, cancellationToken),
            result => { if (result is not null) { changes.Object(result.Created.Kind, result.Created.Id); } });

    public Task<BrokerResult<AdminUserCopyTemplate>> GetCopyTemplateAsync(ClaimsPrincipal user, Guid source, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserCopyTemplate>(AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(Session(user), Target(source)), cancellationToken);

    /// <summary>Creates the copy; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminUserCopyResult>> CopyUserAsync(ClaimsPrincipal user, AdminUserCopyRequest request, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminUserCopyResult>(AdminLifecycleOperations.CopyUser, request with { Session = Session(user) }, cancellationToken),
            result => { if (result is not null) { changes.User(result.Id); } });

    public Task<BrokerResult<AdminUpnSuffixes>> GetUpnSuffixesAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUpnSuffixes>(AdminLifecycleOperations.UpnSuffixes, Session(user), cancellationToken);

    /// <summary>Renames an object; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminObjectDetails>> RenameAsync(ClaimsPrincipal user, AdminRenameRequest request, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminObjectDetails>(AdminLifecycleOperations.Rename, request with { Session = Session(user) }, cancellationToken),
            details => { if (details is not null) { changes.Object(details.Summary.Kind, details.Summary.Id); } });

    public Task<BrokerResult<AdminLifecycleResult>> MoveAsync(
        ClaimsPrincipal user, IReadOnlyList<AdminObjectSummary> targets, Guid destination, bool confirmSelf, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move,
                new AdminMoveRequest(Session(user), [.. targets.Select(item => Target(item.Id))], Target(destination), confirmSelf), cancellationToken),
            result => ReportDone(result, targets));

    public Task<BrokerResult<AdminDeletePreview>> GetDeletePreviewAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminLifecycleResult>> DeleteAsync(
        ClaimsPrincipal user, AdminObjectSummary target, string confirmText, bool subtree, int? confirmChildCount, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        return Saved(broker.CallAsync<AdminLifecycleResult>(AdminLifecycleOperations.Delete,
                new AdminDeleteRequest(Session(user), Target(target.Id), confirmText, subtree, confirmChildCount), cancellationToken),
            result => ReportDone(result, [target]));
    }

    public Task<BrokerResult<AdminDeletePreview>> ClearDeletionProtectionAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminDeletePreview>(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(Session(user), Target(id)), cancellationToken),
            preview => { if (preview is not null) { changes.Object(preview.Target.Kind, id); } });

    /// <summary>Whether the AD Recycle Bin is on, and for how long deleted objects can be restored.</summary>
    public Task<BrokerResult<AdminRecycleBinStatus>> GetRecycleBinStatusAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminRecycleBinStatus>(RecycleBinOperations.Status, Session(user), cancellationToken);

    public Task<BrokerResult<AdminDeletedObjectList>> SearchDeletedAsync(ClaimsPrincipal user, string? query, AdminDeletedFilter filter, int page, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDeletedObjectList>(RecycleBinOperations.Search, new AdminDeletedSearchRequest(Session(user), query, filter, page), cancellationToken);

    public Task<BrokerResult<AdminRestorePreview>> GetRestorePreviewAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminRestorePreview>(RecycleBinOperations.RestorePreview, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    /// <param name="destination">An OU or container to restore into; null for where it was.</param>
    /// <param name="newName">A new name; null keeps the one it had.</param>
    /// <param name="restoreParents">The deleted OUs it was in, as the preview showed them, to restore first; null when there are none to restore.</param>
    public Task<BrokerResult<AdminRestoreResult>> RestoreAsync(
        ClaimsPrincipal user, Guid id, Guid? destination, string? newName, IReadOnlyList<Guid>? restoreParents, CancellationToken cancellationToken) =>
        Saved(broker.CallAsync<AdminRestoreResult>(RecycleBinOperations.Restore,
            new AdminRestoreRequest(Session(user), Target(id), destination is { } chosen ? Target(chosen) : null, newName,
                restoreParents?.Select(Target).ToList()), cancellationToken),
            result => { if (result?.Restored is { } restored) { changes.Object(restored.Kind, restored.Id); } });

    public Task<BrokerResult<PasswordPolicyOverview>> GetPasswordPoliciesAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordPolicyOverview>(PasswordPolicyOperations.List, Session(user), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDetails>> GetPasswordPolicyAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDetails>(PasswordPolicyOperations.Get, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<PasswordSettingsCreated>> CreatePasswordPolicyAsync(ClaimsPrincipal user, string name, PasswordSettingsValues values, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsCreated>(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(Session(user), name, values), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDetails>> ChangePasswordPolicyAsync(
        ClaimsPrincipal user, Guid id, PasswordSettingsValues seen, PasswordSettingsValues wanted, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDetails>(PasswordPolicyOperations.Change,
            new PasswordSettingsChangeRequest(Session(user), Target(id), seen, wanted), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDeleted>> DeletePasswordPolicyAsync(ClaimsPrincipal user, Guid id, string confirmName, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDeleted>(PasswordPolicyOperations.Delete,
            new PasswordSettingsDeleteRequest(Session(user), Target(id), confirmName), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDetails>> ChangePasswordPolicyAppliesToAsync(
        ClaimsPrincipal user, Guid id, IEnumerable<Guid> principals, bool add, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDetails>(PasswordPolicyOperations.ChangeAppliesTo,
            new PasswordSettingsAppliesToRequest(Session(user), Target(id), [.. principals.Select(Target)], add), cancellationToken);

    public Task<BrokerResult<AdminPermissions>> GetPermissionsAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminEffectiveAccess>> GetEffectiveAccessAsync(ClaimsPrincipal user, Guid id, Guid principal, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminEffectiveAccess>(AdminDelegationOperations.EffectiveAccess,
            new AdminEffectiveAccessRequest(Session(user), Target(id), Target(principal)), cancellationToken);

    public Task<BrokerResult<AdminDelegationOptions>> GetDelegationOptionsAsync(ClaimsPrincipal user, Guid ou, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDelegationOptions>(AdminDelegationOperations.Options, new AdminObjectRequest(Session(user), Target(ou)), cancellationToken);

    /// <summary>What a delegation would add; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminDelegationPreview>> PreviewDelegationAsync(ClaimsPrincipal user, AdminDelegationRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request with { Session = Session(user) }, cancellationToken);

    /// <summary>Applies a reviewed delegation; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminPermissions>> ApplyDelegationAsync(ClaimsPrincipal user, AdminDelegationRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Session = Session(user) }, cancellationToken);

    public Task<BrokerResult<AdminPermissions>> RemoveDelegationAsync(ClaimsPrincipal user, Guid ou, IReadOnlyList<AdminAccessEntrySpec> entries, string version, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPermissions>(AdminDelegationOperations.Remove,
            new AdminDelegationRemoveRequest(Session(user), Target(ou), entries, version), cancellationToken);

    /// <summary>A user's sign-ins, bad passwords and lockout time on every domain controller.</summary>
    /// <summary>Whether joining the group can make someone a SHIP admin.</summary>
    public Task<BrokerResult<AdminGroupRoute>> LeadsToAdminsAsync(ClaimsPrincipal user, Guid group, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminGroupRoute>(AdminObjectOperations.LeadsToAdmins, new AdminObjectRequest(Session(user), Target(group)), cancellationToken);

    /// <summary>The app tiles the user would see on their own Home page.</summary>
    public Task<BrokerResult<AppTileList>> GetUserAppsAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AppTileList>(AppTileOperations.OfUser, new AdminUserRequest(Session(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminSignInActivity>> GetSignInActivityAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminSignInActivity>(AdminLockoutOperations.SignIns, new AdminUserRequest(Session(user), Target(id)), cancellationToken);

    /// <summary>Where a user's failed sign-ins and lockouts come from, from the Security log; it may read for up to 30 seconds.</summary>
    /// <param name="hours">How many hours back; null for as far as the broker allows.</param>
    public Task<BrokerResult<AdminLockoutReport>> FindLockoutSourcesAsync(ClaimsPrincipal user, Guid id, int? hours, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLockoutReport>(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(Session(user), Target(id), hours), cancellationToken, LockoutSearchTimeout);

    // A save committed, even when SHIP then couldn't read the object back or only part of it was applied.
    private static bool Committed<T>(BrokerResult<T> result)
        where T : class =>
        result.Value is not null || result.ErrorCode is AdminErrorCodes.SavedButUnreadable or AdminErrorCodes.PartiallyApplied or AdminLifecycleErrorCodes.PartiallyApplied;

    // Reports the save for Dock hosts once it has committed; with no answer to go by, the value is null.
    private static async Task<BrokerResult<T>> Saved<T>(Task<BrokerResult<T>> call, Action<T?> report)
        where T : class
    {
        var result = await call;
        if (Committed(result))
        {
            report(result.Value);
        }

        return result;
    }

    // One hint per save: the first user or group that was done. The host's read finds the rest.
    private void ReportDone(AdminLifecycleResult? result, IReadOnlyList<AdminObjectSummary> targets)
    {
        var done = result?.Objects.Where(item => item.Done).Select(item => item.Id).ToHashSet();
        if (targets.FirstOrDefault(item => done?.Contains(item.Id) == true && item.Kind is AdminObjectKind.User or AdminObjectKind.Group) is { } first)
        {
            changes.Object(first.Kind, first.Id);
        }
    }

    private static string Target(Guid id) => id.ToString("D");

    /// <summary>The session to send, with the browser's address when the portal is sure of it.</summary>
    private SessionRequest Session(ClaimsPrincipal user) => ShipClaims.ToSessionRequest(user, address);

    // Asks the broker and remembers the answer (or forgets an old one when there's none).
    private async Task<BrokerResult<AdminCapabilities>> FetchAsync(ClaimsPrincipal user, string key, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var session = Session(user);
        var result = await broker.CallAsync<AdminCapabilities>(AdminOperations.Capabilities, session, cancellationToken);
        if (result.Value is { } value)
        {
            Prune(now);
            _capabilities[key] = (now, session.ClientAddress, value);
        }
        else
        {
            _capabilities.TryRemove(key, out _);
        }

        return result;
    }

    private void Prune(DateTimeOffset now)
    {
        if (_capabilities.Count < MaxCachedSessions)
        {
            return;
        }

        foreach (var (key, entry) in _capabilities)
        {
            if (now - entry.Fetched >= CapabilitiesCacheTime)
            {
                _capabilities.TryRemove(key, out _);
            }
        }
    }
}

/// <summary>The capabilities <see cref="AdminClient"/> remembers for a minute, by portal session, shared by every request and circuit.</summary>
internal sealed class AdminCapabilitiesCache
{
    public ConcurrentDictionary<string, (DateTimeOffset Fetched, string? Address, AdminCapabilities Value)> Items { get; } = new(StringComparer.Ordinal);
}
