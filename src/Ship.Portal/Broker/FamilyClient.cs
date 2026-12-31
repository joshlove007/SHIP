using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Embedding;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for family accounts: My family for parents and the console's Family page for admins. The broker checks the parent
/// link, the kids' OUs and the protected-account rules on every call; requests carry the browser's address, since admin
/// calls (<c>AsAdmin</c>) follow <c>Admin:AllowedNetworks</c>.
/// </summary>
internal sealed class FamilyClient(BrokerClient broker, ClientAddress address, DockChanges changes)
{
    public Task<BrokerResult<FamilyCapabilities>> GetCapabilitiesAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<FamilyCapabilities>(FamilyOperations.Capabilities, Session(user), cancellationToken);

    public Task<BrokerResult<FamilyView>> GetMineAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<FamilyView>(FamilyOperations.Mine, Session(user), cancellationToken);

    public Task<BrokerResult<FamilyAdminOverview>> GetOverviewAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<FamilyAdminOverview>(FamilyOperations.AdminOverview, Session(user), cancellationToken);

    public Task<BrokerResult<FamilyKid>> ResetPasswordAsync(ClaimsPrincipal user, Guid kid, string password, bool asAdmin, CancellationToken cancellationToken) =>
        Saved(kid, broker.CallAsync<FamilyKid>(FamilyOperations.ResetPassword, new FamilyPasswordRequest(Session(user), Kid(kid), password, asAdmin), cancellationToken));

    public Task<BrokerResult<FamilyKid>> PauseAsync(ClaimsPrincipal user, Guid kid, bool paused, bool asAdmin, CancellationToken cancellationToken) =>
        Saved(kid, broker.CallAsync<FamilyKid>(FamilyOperations.Pause, new FamilyPauseRequest(Session(user), Kid(kid), paused, asAdmin), cancellationToken));

    public Task<BrokerResult<FamilyKid>> ExtendAsync(ClaimsPrincipal user, Guid kid, int? minutes, string? until, bool asAdmin, CancellationToken cancellationToken) =>
        Saved(kid, broker.CallAsync<FamilyKid>(FamilyOperations.Extend, new FamilyExtendRequest(Session(user), Kid(kid), minutes, until, asAdmin), cancellationToken));

    public Task<BrokerResult<FamilyKid>> EndExtensionAsync(ClaimsPrincipal user, Guid kid, bool asAdmin, CancellationToken cancellationToken) =>
        Saved(kid, broker.CallAsync<FamilyKid>(FamilyOperations.EndExtension, new FamilyKidRequest(Session(user), Kid(kid), asAdmin), cancellationToken));

    public Task<BrokerResult<FamilyKid>> SetScheduleAsync(
        ClaimsPrincipal user, Guid kid, FamilyHoursMode mode, IReadOnlyList<string>? schedules, string? logonHours, bool bedtime, CancellationToken cancellationToken) =>
        Saved(kid, broker.CallAsync<FamilyKid>(FamilyOperations.SetSchedule, new FamilyScheduleRequest(Session(user), Kid(kid), mode, schedules, logonHours, bedtime), cancellationToken));

    public Task<BrokerResult<FamilyKid>> SetParentsAsync(ClaimsPrincipal user, Guid kid, IReadOnlyList<Guid> parents, CancellationToken cancellationToken) =>
        Saved(kid, broker.CallAsync<FamilyKid>(FamilyOperations.SetParents, new FamilyParentsRequest(Session(user), Kid(kid), [.. parents.Select(Kid)]), cancellationToken));

    private SessionRequest Session(ClaimsPrincipal user) => ShipClaims.ToSessionRequest(user, address);

    private static string Kid(Guid id) => id.ToString("D");

    // Every change here is to the child's account.
    private async Task<BrokerResult<FamilyKid>> Saved(Guid kid, Task<BrokerResult<FamilyKid>> call)
    {
        var result = await call;
        if (result.Value is not null)
        {
            changes.User(kid);
        }

        return result;
    }
}
