using System.Globalization;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.Extend"/>: more time for a kid whose hours SHIP manages, "30 more minutes" or "until 22:00
/// tonight", at most <see cref="FamilyPolicy.MaxExtension"/> from now. The hours it needs are added to logonHours as the
/// parent or admin (S4U); the scheduler takes them back when it ends, as the same person, and bedtime (when on) lets the kid
/// in until then. The hours' own writes (daylight saving time) still run as the admin who applied them. A new extension
/// replaces the one before. Refused while the account's hours were changed outside SHIP.
/// </summary>
public sealed class FamilyExtendOperation(FamilyActions actions) : IDirectoryWriteOperation
{
    public const int MinMinutes = 5;

    public string Name => FamilyOperations.Extend;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<FamilyExtendRequest>(request, out var input) || (input.Minutes is null) == (input.Until is null) ||
            input.Minutes is < MinMinutes or > 24 * 60 || (input.Until is not null && ParseTime(input.Until) is null))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Kid, input.AsAdmin, "grant more time", needsRecentSignIn: false, async (change, ct) =>
        {
            var (kid, known, now) = (change.Kid, change.KidState, change.Now);
            BrokerResponse Refuse(string message) => BrokerResponse.Fail(change.Request.Id, FamilyErrorCodes.ExtensionRefused, message);
            if (known.Mode == FamilyHoursMode.NotManaged)
            {
                return (Refuse("SHIP doesn't manage this account's hours, so there's nothing to extend. An administrator can give it a schedule."), "its hours aren't managed by SHIP");
            }

            _ = FamilyHours.Desired(known, change.Policy, change.Zone, now, out var schedulesKnown);
            if (!schedulesKnown)
            {
                return (Refuse("One of this account's schedules isn't in the settings anymore. Ask an administrator to choose its schedule again."), "a schedule it had is gone from the settings");
            }

            if (known.HoursStopped || kid.LogonHoursUnreadable || (known.HasWritten && kid.LogonHours != known.Written))
            {
                return (Refuse("This account's hours were changed outside SHIP. Ask an administrator to apply its schedule again."), "its logonHours were changed outside SHIP");
            }

            DateTimeOffset until;
            if (input.Minutes is { } minutes)
            {
                until = now.AddMinutes(minutes);
            }
            else if (Tonight(ParseTime(input.Until)!.Value, change.Zone, now) is { } at)
            {
                until = at;
            }
            else
            {
                return (Refuse($"It's past {input.Until} already. Pick a later time, or add minutes instead."), "the time asked for has passed today");
            }

            if (until - now > change.Policy.MaxExtension)
            {
                var most = change.Policy.MaxExtension;
                return (Refuse($"That's more than the {Describe(most)} allowed at once."), $"longer than Family:MaxExtension ({most})");
            }

            var before = change.State.ToJson();
            (known.ExtensionFrom, known.ExtensionUntil, known.ExtendedBy, known.RetryAfter, known.Problem) = (now, until, change.Actor.Actor, null, null);
            var desired = FamilyHours.Desired(known, change.Policy, change.Zone, now, out _);
            (known.Written, known.HasWritten) = (desired, true);
            return await actions.SaveThenAsync(change, before, () => actions.WriteHoursAsync(change.Actor.Account, kid, desired, ct), $" until {until:u}");
        }, cancellationToken);
    }

    /// <summary>A time of day as HH:mm, or null.</summary>
    public static TimeOnly? ParseTime(string? text) =>
        TimeOnly.TryParseExact(text, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time) ? time : null;

    /// <summary>Today's <paramref name="time"/> in <paramref name="zone"/>, as a moment; null when it has passed or doesn't exist today.</summary>
    public static DateTimeOffset? Tonight(TimeOnly time, TimeZoneInfo zone, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var local = TimeZoneInfo.ConvertTime(now, zone);
        var wanted = DateOnly.FromDateTime(local.DateTime).ToDateTime(time, DateTimeKind.Unspecified);
        if (zone.IsInvalidTime(wanted))
        {
            return null;
        }

        var at = new DateTimeOffset(wanted, zone.GetUtcOffset(wanted));
        return at > now ? at : null;
    }

    private static string Describe(TimeSpan span) =>
        span.TotalMinutes < 60 ? $"{span.TotalMinutes:0} minutes" : span.Minutes == 0 ? $"{span.TotalHours:0} hours" : $"{(int)span.TotalHours} hours {span.Minutes} minutes";
}
