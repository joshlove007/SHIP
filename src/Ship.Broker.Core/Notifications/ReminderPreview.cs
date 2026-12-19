namespace Ship.Broker.Core.Notifications;

/// <summary>What a preview found: why it can't run (<see cref="Refusal"/>), or the plan and a line per person (the first few).</summary>
public sealed record ReminderPreview(string? Refusal, ReminderPlan? Plan, IReadOnlyList<string> Lines)
{
    public static ReminderPreview Refused(string reason) => new(reason, null, []);
}
