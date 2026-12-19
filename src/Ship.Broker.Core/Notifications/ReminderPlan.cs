namespace Ship.Broker.Core.Notifications;

/// <summary>Who a run of reminders would send to, and who it leaves out.</summary>
/// <param name="Due">The reminders to send now, soonest expiry first, at most <see cref="NotificationsPolicy.MaxRemindersPerRun"/>.</param>
/// <param name="Deferred">Due, but over the limit for one run.</param>
/// <param name="AlreadySent">Already reminded for this password and number of days.</param>
/// <param name="NoAddress">Due, but without an address to send to.</param>
/// <param name="Scanned">Directory entries read.</param>
/// <param name="Truncated">The directory had more than <see cref="ExpiryReminders.MaxScanned"/>.</param>
public sealed record ReminderPlan(IReadOnlyList<PlannedReminder> Due, int Deferred, int AlreadySent, int NoAddress, int Scanned, bool Truncated);
