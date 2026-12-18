using System.Collections.Concurrent;
using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for the directory admin console. The broker checks admin rights on every call; the cached capabilities here only
/// decide what the portal shows (the app bar link, the console pages).
/// </summary>
internal sealed class AdminClient(BrokerClient broker, Profile.EnrolledAuthenticators enrolled, TimeProvider timeProvider)
{
    private static readonly TimeSpan CapabilitiesCacheTime = TimeSpan.FromMinutes(1);
    private const int MaxCachedSessions = 1000;

    private readonly ConcurrentDictionary<string, (DateTimeOffset Fetched, AdminCapabilities Value)> _capabilities = new(StringComparer.Ordinal);

    /// <summary>What this session may do in the console, cached briefly per portal session.</summary>
    public async Task<BrokerResult<AdminCapabilities>> GetCapabilitiesAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var key = user.FindFirstValue(ShipClaims.PortalSession);
        if (user.Identity?.IsAuthenticated != true || string.IsNullOrEmpty(key))
        {
            return new BrokerResult<AdminCapabilities>(null, BrokerErrorCodes.InvalidSession, null);
        }

        var now = timeProvider.GetUtcNow();
        if (_capabilities.TryGetValue(key, out var cached) && now - cached.Fetched < CapabilitiesCacheTime)
        {
            return new BrokerResult<AdminCapabilities>(cached.Value, null, null);
        }

        return await FetchAsync(user, key, cancellationToken);
    }

    /// <summary>
    /// Asks the broker now, bypassing the cache, for decisions the portal makes itself (portal settings, unpairing): only a
    /// current admin who signed in recently passes.
    /// </summary>
    public async Task<(bool Allowed, string? ErrorCode)> AuthorizeChangeAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var key = user.FindFirstValue(ShipClaims.PortalSession);
        if (user.Identity?.IsAuthenticated != true || string.IsNullOrEmpty(key))
        {
            return (false, BrokerErrorCodes.InvalidSession);
        }

        // Straight to the broker, never through the cache: forgetting first isn't enough, since a request running meanwhile
        // could put an older answer back before this one reads it.
        var result = await FetchAsync(user, key, cancellationToken);
        return result.Value switch
        {
            null => (false, result.ErrorCode),
            { IsAdmin: false } => (false, AdminErrorCodes.NotAdmin),
            { RecentSignInUntil: { } until } when until > timeProvider.GetUtcNow() => (true, null),
            _ => (false, AdminErrorCodes.ReauthenticationRequired),
        };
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
        broker.CallAsync<AdminUserSearchResult>(AdminOperations.SearchUsers, new AdminUserSearchRequest(ShipClaims.ToSessionRequest(user), query, page), cancellationToken);

    public Task<BrokerResult<AdminUserDetails>> GetUserAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserDetails>(AdminOperations.GetUser, new AdminUserRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminUserDetails>> ResetPasswordAsync(
        ClaimsPrincipal user, Guid id, string newPassword, bool mustChangeAtNextSignIn, bool unlock, IReadOnlyList<string>? acceptProblems, CancellationToken cancellationToken, bool notify = false) =>
        broker.CallAsync<AdminUserDetails>(
            AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(ShipClaims.ToSessionRequest(user), Target(id), newPassword, mustChangeAtNextSignIn, unlock, acceptProblems, notify),
            cancellationToken);

    /// <summary>The rules a new password for this user must meet, and where a reset notice would go.</summary>
    public Task<BrokerResult<AdminPasswordRules>> GetPasswordRulesAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPasswordRules>(AdminAccountOperations.PasswordRules, new AdminUserRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminAccountTab>> GetAccountAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminAccountTab>(AdminAccountOperations.Get, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminAccountTab>> ChangeAccountAsync(ClaimsPrincipal user, Guid id, AdminAccountState seen, AdminAccountState wanted, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminAccountTab>(AdminAccountOperations.Change, new AdminAccountChangeRequest(ShipClaims.ToSessionRequest(user), Target(id), seen, wanted), cancellationToken);

    public Task<BrokerResult<AdminOrganizationTab>> GetOrganizationAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminOrganizationTab>(AdminAccountOperations.GetOrganization, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminOrganizationTab>> ChangeOrganizationAsync(ClaimsPrincipal user, Guid id, IReadOnlyList<AdminAttributeEdit> edits, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminOrganizationTab>(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(ShipClaims.ToSessionRequest(user), Target(id), edits), cancellationToken);

    public Task<BrokerResult<AdminUserDetails>> UnlockAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserDetails>(AdminOperations.Unlock, new AdminUserRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminUserDetails>> SetEnabledAsync(ClaimsPrincipal user, Guid id, bool enabled, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserDetails>(AdminOperations.SetEnabled, new AdminSetEnabledRequest(ShipClaims.ToSessionRequest(user), Target(id), enabled), cancellationToken);

    public Task<BrokerResult<AdminUserDetails>> ClearQuestionsAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserDetails>(AdminOperations.ClearQuestions, new AdminUserRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    /// <summary>One level of the tree (or a container's contents); <paramref name="parent"/> null is the domain.</summary>
    public Task<BrokerResult<AdminObjectList>> GetChildrenAsync(
        ClaimsPrincipal user, Guid? parent, bool containersOnly, bool advanced, string? query, int page, int pageSize, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectList>(AdminObjectOperations.Children,
            new AdminChildrenRequest(ShipClaims.ToSessionRequest(user), parent is { } id ? Target(id) : null, containersOnly, advanced, query, page, pageSize), cancellationToken);

    public Task<BrokerResult<AdminObjectList>> SearchObjectsAsync(
        ClaimsPrincipal user, string? query, AdminObjectFilter filter, int page, CancellationToken cancellationToken, int pageSize = AdminObjectSearchRequest.DefaultPageSize) =>
        broker.CallAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(ShipClaims.ToSessionRequest(user), query, filter, page, pageSize), cancellationToken);

    public Task<BrokerResult<AdminObjectDetails>> GetObjectAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminObjectList>> GetMembersAsync(ClaimsPrincipal user, Guid group, string? query, int page, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectList>(AdminObjectOperations.Members, new AdminMembersRequest(ShipClaims.ToSessionRequest(user), Target(group), query, page), cancellationToken);

    public Task<BrokerResult<AdminMembershipChangeResult>> ChangeMembershipAsync(
        ClaimsPrincipal user, IEnumerable<Guid> groups, IEnumerable<Guid> members, bool add, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminMembershipChangeResult>(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(ShipClaims.ToSessionRequest(user), [.. groups.Select(Target)], [.. members.Select(Target)], add), cancellationToken);

    public Task<BrokerResult<AdminObjectDetails>> SetComputerEnabledAsync(ClaimsPrincipal user, Guid id, bool enabled, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectDetails>(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(ShipClaims.ToSessionRequest(user), Target(id), enabled), cancellationToken);

    public Task<BrokerResult<AdminAttributeSheet>> GetAttributesAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminAttributeSheet>(AdminObjectOperations.Attributes, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminAttributeSheet>> ChangeAttributesAsync(ClaimsPrincipal user, Guid id, IReadOnlyList<AdminAttributeEdit> edits, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminAttributeSheet>(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(ShipClaims.ToSessionRequest(user), Target(id), edits), cancellationToken);
    public async Task<BrokerResult<AdminUserDetails>> ResetAuthenticatorAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<AdminUserDetails>(AdminOperations.ResetAuthenticator, new AdminUserRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);
        if (result.Value is { } details)
        {
            enrolled.Removed(details.Summary.Sid);
        }

        return result;
    }

    public Task<BrokerResult<AdminLapsStatus>> GetLapsAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLapsStatus>(AdminSecretOperations.Laps, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(computer)), cancellationToken);

    /// <summary>The LAPS password, for showing it once; callers keep it only while it's on screen.</summary>
    public Task<BrokerResult<AdminLapsPassword>> RevealLapsAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLapsPassword>(AdminSecretOperations.RevealLaps, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(computer)), cancellationToken);

    public Task<BrokerResult<AdminLapsStatus>> ExpireLapsAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLapsStatus>(AdminSecretOperations.ExpireLaps, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(computer)), cancellationToken);

    public Task<BrokerResult<AdminBitLockerKeyList>> GetBitLockerKeysAsync(ClaimsPrincipal user, Guid computer, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBitLockerKeyList>(AdminSecretOperations.BitLockerKeys, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(computer)), cancellationToken);

    /// <summary>A BitLocker recovery password, for showing it once; callers keep it only while it's on screen.</summary>
    public Task<BrokerResult<AdminBitLockerPassword>> RevealBitLockerAsync(ClaimsPrincipal user, Guid computer, Guid key, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBitLockerPassword>(AdminSecretOperations.RevealBitLocker,
            new AdminBitLockerKeyRequest(ShipClaims.ToSessionRequest(user), Target(computer), Target(key)), cancellationToken);

    public Task<BrokerResult<AdminBitLockerKeyList>> FindBitLockerKeysAsync(ClaimsPrincipal user, string keyId, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminBitLockerKeyList>(AdminSecretOperations.FindBitLocker, new AdminBitLockerSearchRequest(ShipClaims.ToSessionRequest(user), keyId), cancellationToken);

    /// <summary>What the New wizard offers for <paramref name="kind"/>, and whether <paramref name="parent"/> can hold it.</summary>
    public Task<BrokerResult<AdminCreateOptions>> GetCreateOptionsAsync(ClaimsPrincipal user, AdminNewObjectKind kind, Guid? parent, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminCreateOptions>(AdminCreateOperations.Options,
            new AdminCreateOptionsRequest(ShipClaims.ToSessionRequest(user), kind, parent is { } id ? Target(id) : null), cancellationToken);

    public Task<BrokerResult<AdminNameCheck>> CheckNamesAsync(
        ClaimsPrincipal user, AdminNewObjectKind kind, Guid? parent, string? name, string? samAccountName, string? userPrincipalName, string? mail, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminNameCheck>(AdminCreateOperations.CheckNames,
            new AdminNameCheckRequest(ShipClaims.ToSessionRequest(user), kind, parent is { } id ? Target(id) : null, name, samAccountName, userPrincipalName, mail), cancellationToken);

    /// <summary>Creates the object; <paramref name="request"/>'s session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminCreateResult>> CreateAsync(ClaimsPrincipal user, AdminCreateRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminCreateResult>(AdminCreateOperations.Create, request with { Session = ShipClaims.ToSessionRequest(user) }, cancellationToken);

    public Task<BrokerResult<AdminUserCopyTemplate>> GetCopyTemplateAsync(ClaimsPrincipal user, Guid source, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserCopyTemplate>(AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(source)), cancellationToken);

    /// <summary>Creates the copy; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminUserCopyResult>> CopyUserAsync(ClaimsPrincipal user, AdminUserCopyRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUserCopyResult>(AdminLifecycleOperations.CopyUser, request with { Session = ShipClaims.ToSessionRequest(user) }, cancellationToken);

    public Task<BrokerResult<AdminUpnSuffixes>> GetUpnSuffixesAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminUpnSuffixes>(AdminLifecycleOperations.UpnSuffixes, ShipClaims.ToSessionRequest(user), cancellationToken);

    /// <summary>Renames an object; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminObjectDetails>> RenameAsync(ClaimsPrincipal user, AdminRenameRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminObjectDetails>(AdminLifecycleOperations.Rename, request with { Session = ShipClaims.ToSessionRequest(user) }, cancellationToken);

    public Task<BrokerResult<AdminLifecycleResult>> MoveAsync(ClaimsPrincipal user, IEnumerable<Guid> targets, Guid destination, bool confirmSelf, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move,
            new AdminMoveRequest(ShipClaims.ToSessionRequest(user), [.. targets.Select(Target)], Target(destination), confirmSelf), cancellationToken);

    public Task<BrokerResult<AdminDeletePreview>> GetDeletePreviewAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminLifecycleResult>> DeleteAsync(ClaimsPrincipal user, Guid id, string confirmText, bool subtree, int? confirmChildCount, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminLifecycleResult>(AdminLifecycleOperations.Delete,
            new AdminDeleteRequest(ShipClaims.ToSessionRequest(user), Target(id), confirmText, subtree, confirmChildCount), cancellationToken);

    public Task<BrokerResult<AdminDeletePreview>> ClearDeletionProtectionAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDeletePreview>(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    /// <summary>Whether the AD Recycle Bin is on, and for how long deleted objects can be restored.</summary>
    public Task<BrokerResult<AdminRecycleBinStatus>> GetRecycleBinStatusAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminRecycleBinStatus>(RecycleBinOperations.Status, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<AdminDeletedObjectList>> SearchDeletedAsync(ClaimsPrincipal user, string? query, AdminDeletedFilter filter, int page, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDeletedObjectList>(RecycleBinOperations.Search, new AdminDeletedSearchRequest(ShipClaims.ToSessionRequest(user), query, filter, page), cancellationToken);

    public Task<BrokerResult<AdminRestorePreview>> GetRestorePreviewAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminRestorePreview>(RecycleBinOperations.RestorePreview, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    /// <param name="destination">An OU or container to restore into; null for where it was.</param>
    /// <param name="newName">A new name; null keeps the one it had.</param>
    /// <param name="restoreParents">The deleted OUs it was in, as the preview showed them, to restore first; null when there are none to restore.</param>
    public Task<BrokerResult<AdminRestoreResult>> RestoreAsync(
        ClaimsPrincipal user, Guid id, Guid? destination, string? newName, IReadOnlyList<Guid>? restoreParents, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminRestoreResult>(RecycleBinOperations.Restore,
            new AdminRestoreRequest(ShipClaims.ToSessionRequest(user), Target(id), destination is { } chosen ? Target(chosen) : null, newName,
                restoreParents?.Select(Target).ToList()), cancellationToken);

    public Task<BrokerResult<PasswordPolicyOverview>> GetPasswordPoliciesAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordPolicyOverview>(PasswordPolicyOperations.List, ShipClaims.ToSessionRequest(user), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDetails>> GetPasswordPolicyAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDetails>(PasswordPolicyOperations.Get, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<PasswordSettingsCreated>> CreatePasswordPolicyAsync(ClaimsPrincipal user, string name, PasswordSettingsValues values, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsCreated>(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(ShipClaims.ToSessionRequest(user), name, values), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDetails>> ChangePasswordPolicyAsync(
        ClaimsPrincipal user, Guid id, PasswordSettingsValues seen, PasswordSettingsValues wanted, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDetails>(PasswordPolicyOperations.Change,
            new PasswordSettingsChangeRequest(ShipClaims.ToSessionRequest(user), Target(id), seen, wanted), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDeleted>> DeletePasswordPolicyAsync(ClaimsPrincipal user, Guid id, string confirmName, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDeleted>(PasswordPolicyOperations.Delete,
            new PasswordSettingsDeleteRequest(ShipClaims.ToSessionRequest(user), Target(id), confirmName), cancellationToken);

    public Task<BrokerResult<PasswordSettingsDetails>> ChangePasswordPolicyAppliesToAsync(
        ClaimsPrincipal user, Guid id, IEnumerable<Guid> principals, bool add, CancellationToken cancellationToken) =>
        broker.CallAsync<PasswordSettingsDetails>(PasswordPolicyOperations.ChangeAppliesTo,
            new PasswordSettingsAppliesToRequest(ShipClaims.ToSessionRequest(user), Target(id), [.. principals.Select(Target)], add), cancellationToken);

    public Task<BrokerResult<AdminPermissions>> GetPermissionsAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(id)), cancellationToken);

    public Task<BrokerResult<AdminEffectiveAccess>> GetEffectiveAccessAsync(ClaimsPrincipal user, Guid id, Guid principal, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminEffectiveAccess>(AdminDelegationOperations.EffectiveAccess,
            new AdminEffectiveAccessRequest(ShipClaims.ToSessionRequest(user), Target(id), Target(principal)), cancellationToken);

    public Task<BrokerResult<AdminDelegationOptions>> GetDelegationOptionsAsync(ClaimsPrincipal user, Guid ou, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDelegationOptions>(AdminDelegationOperations.Options, new AdminObjectRequest(ShipClaims.ToSessionRequest(user), Target(ou)), cancellationToken);

    /// <summary>What a delegation would add; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminDelegationPreview>> PreviewDelegationAsync(ClaimsPrincipal user, AdminDelegationRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request with { Session = ShipClaims.ToSessionRequest(user) }, cancellationToken);

    /// <summary>Applies a reviewed delegation; the request's session is replaced with this user's.</summary>
    public Task<BrokerResult<AdminPermissions>> ApplyDelegationAsync(ClaimsPrincipal user, AdminDelegationRequest request, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Session = ShipClaims.ToSessionRequest(user) }, cancellationToken);

    public Task<BrokerResult<AdminPermissions>> RemoveDelegationAsync(ClaimsPrincipal user, Guid ou, IReadOnlyList<AdminAccessEntrySpec> entries, string version, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminPermissions>(AdminDelegationOperations.Remove,
            new AdminDelegationRemoveRequest(ShipClaims.ToSessionRequest(user), Target(ou), entries, version), cancellationToken);

    private static string Target(Guid id) => id.ToString("D");

    // Asks the broker and remembers the answer (or forgets an old one when there's none).
    private async Task<BrokerResult<AdminCapabilities>> FetchAsync(ClaimsPrincipal user, string key, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var result = await broker.CallAsync<AdminCapabilities>(AdminOperations.Capabilities, ShipClaims.ToSessionRequest(user), cancellationToken);
        if (result.Value is { } value)
        {
            Prune(now);
            _capabilities[key] = (now, value);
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
