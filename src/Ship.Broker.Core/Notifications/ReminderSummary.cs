namespace Ship.Broker.Core.Notifications;

/// <summary>How a run of reminders went.</summary>
/// <param name="Left">Due but not sent or failed: over the limit for one run, or after the run stopped early.</param>
/// <param name="StoppedEarly">Mail kept failing, or the record of sent reminders couldn't be saved.</param>
public sealed record ReminderSummary(int Sent, int Failed, int Left, int AlreadySent, int NoAddress, int Scanned, bool Truncated, bool StoppedEarly);
