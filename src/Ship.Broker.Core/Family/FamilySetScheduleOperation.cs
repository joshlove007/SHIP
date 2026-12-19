using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.SetSchedule"/>: an admin applies named schedules, custom hours or "any time" to a kid's
/// logonHours, as the admin (S4U), and turns bedtime on or off for them (only offered while <see cref="FamilyPolicy.Bedtime"/>
/// is on). From then on the scheduler keeps the hours right across daylight saving time, writing them as the same admin.
/// </summary>
public sealed class FamilySetScheduleOperation(FamilyActions actions) : IDirectoryWriteOperation
{
    public string Name => FamilyOperations.SetSchedule;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<FamilyScheduleRequest>(request, out var input) || !Enum.IsDefined(input.Mode) ||
            (input.Mode == FamilyHoursMode.Schedule
                ? input.Schedules is not { Count: > 0 and <= FamilyScheduleRequest.MaxSchedules } names || names.Any(name => name is not { Length: > 0 and <= 64 }) || input.LogonHours is not null
                : input.Schedules is { Count: > 0 }) ||
            (input.Mode != FamilyHoursMode.Custom && input.LogonHours is not null) || (input.LogonHours is not null && !AccountRestrictions.IsLogonHours(input.LogonHours)) ||
            (input.Mode == FamilyHoursMode.NotManaged && input.Bedtime))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Kid, asAdmin: true, "set sign-in hours", needsRecentSignIn: false, async (change, ct) =>
        {
            var (kid, known, policy) = (change.Kid, change.KidState, change.Policy);
            if (input.Bedtime && !policy.Bedtime)
            {
                return (BrokerResponse.Fail(change.Request.Id, FamilyErrorCodes.Disabled, "Bedtime is turned off in the Family settings."), "bedtime isn't allowed (Family:Bedtime is off)");
            }

            List<string> schedules = [];
            foreach (var name in input.Schedules ?? [])
            {
                if (policy.Schedule(name) is not { } schedule)
                {
                    return (BrokerResponse.Fail(change.Request.Id, FamilyErrorCodes.UnknownSchedule, $"There's no schedule called \"{name.Trim()}\" in the Family settings (anymore)."), $"no schedule called {name.Trim()}");
                }

                if (!schedules.Contains(schedule.Name.Trim(), StringComparer.OrdinalIgnoreCase))
                {
                    schedules.Add(schedule.Name.Trim());
                }
            }

            var before = change.State.ToJson();
            known.Mode = input.Mode;
            known.Schedules = schedules;
            known.Custom = input.Mode == FamilyHoursMode.Custom ? AccountRestrictions.NormalizeLogonHours(input.LogonHours) : null;
            known.Bedtime = input.Bedtime;
            (known.Actor, known.Problem, known.RetryAfter, known.HoursStopped) = (change.Actor.Actor, null, null, false);
            if (input.Mode == FamilyHoursMode.NotManaged)
            {
                (known.ExtensionFrom, known.ExtensionUntil, known.ExtendedBy) = (null, null, null);
            }

            // Not managed means any time: nobody is left with hours SHIP no longer looks after.
            var desired = input.Mode == FamilyHoursMode.NotManaged ? null : FamilyHours.Desired(known, policy, change.Zone, change.Now, out _);
            (known.Written, known.HasWritten) = (desired, input.Mode != FamilyHoursMode.NotManaged);
            var detail = input.Mode switch
            {
                FamilyHoursMode.Schedule => $": {string.Join(", ", schedules)}",
                FamilyHoursMode.Custom => ": custom hours",
                _ => ": any time",
            } + (input.Bedtime ? ", with bedtime" : string.Empty);
            return await actions.SaveThenAsync(change, before, () => actions.WriteHoursAsync(change.Actor.Account, kid, desired, ct), detail);
        }, cancellationToken);
    }
}
