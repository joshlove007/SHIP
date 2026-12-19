using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for attribute history and SHIP's activity log in the admin console. The broker checks the admin, reads the history
/// as the admin and reads its own event log; the portal only passes filters on.
/// </summary>
internal sealed class HistoryClient(BrokerClient broker, ClientAddress address)
{
    /// <summary>Searches read up to thousands of events from the domain controller's log, so they get longer than the usual 30 seconds.</summary>
    private static readonly TimeSpan LongCall = TimeSpan.FromMinutes(2);

    public Task<BrokerResult<AdminAttributeHistory>> GetAttributeHistoryAsync(ClaimsPrincipal user, Guid target, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminAttributeHistory>(AdminHistoryOperations.Attributes, new AdminObjectRequest(ShipClaims.ToSessionRequest(user, address), target.ToString("D")), cancellationToken);

    /// <param name="earlier">An earlier page of the same search, so this page holds the same events: its time range and cutoff.</param>
    public Task<BrokerResult<AdminActivityPage>> SearchAsync(ClaimsPrincipal user, ActivityFilter filter, int page, int pageSize, CancellationToken cancellationToken, AdminActivityPage? earlier = null) =>
        broker.CallAsync<AdminActivityPage>(AdminHistoryOperations.Activity, filter.ToRequest(ShipClaims.ToSessionRequest(user, address), page, pageSize, earlier), cancellationToken, LongCall);

    public Task<BrokerResult<AdminActivityPage>> ExportAsync(ClaimsPrincipal user, ActivityFilter filter, CancellationToken cancellationToken) =>
        broker.CallAsync<AdminActivityPage>(AdminHistoryOperations.ExportActivity, filter.ToRequest(ShipClaims.ToSessionRequest(user, address), 0, 1), cancellationToken, LongCall);
}

/// <summary>
/// What the Activity page searches for, as it travels in its address and the CSV link. Days are whole days in the portal's
/// time zone (the one dates are shown in), both included.
/// </summary>
public sealed record ActivityFilter(
    DateOnly? From = null,
    DateOnly? To = null,
    string? Feature = null,
    AdminActivityOutcome? Outcome = null,
    string? Actor = null,
    Guid? Target = null,
    string? Text = null)
{
    /// <param name="earlier">An earlier page of this search: its exact time range and cutoff are used, so the pages hold the same events.</param>
    public AdminActivityRequest ToRequest(SessionRequest session, int page, int pageSize, AdminActivityPage? earlier = null) =>
        earlier is { Through: { } through }
            ? new(session, earlier.From, earlier.To, Feature, null, null, Outcome, Actor, Target?.ToString("D"), Text, page, pageSize, through)
            : new(session, Start(From), Start(To?.AddDays(1)), Feature, null, null, Outcome, Actor, Target?.ToString("D"), Text, page, pageSize);

    /// <summary>Tells two filters apart, so a page can drop results for one it has moved on from.</summary>
    public string Key => string.Join('\n', From, To, Feature, Outcome, Actor, Target, Text);

    private static DateTimeOffset? Start(DateOnly? day)
    {
        if (day is not { } date)
        {
            return null;
        }

        var midnight = date.ToDateTime(TimeOnly.MinValue, DateTimeKind.Unspecified);
        return new DateTimeOffset(midnight, TimeZoneInfo.Local.GetUtcOffset(midnight));
    }
}
