namespace Ship.Broker.Core.Notifications;

/// <summary>How a run of reminders went.</summary>
/// <param name="Sent">Reached every address it was due at.</param>
/// <param name="Failed">Reached none of them.</param>
/// <param name="Left">Due but not tried: over the limit for one run, or after the run stopped early.</param>
/// <param name="StoppedEarly">Mail kept failing, or the record of sent reminders couldn't be saved.</param>
/// <param name="PartlySent">Reached some of the addresses (<see cref="NotificationRecipient.Both"/>); the others are tried again on the next run.</param>
/// <param name="Expired">Skipped (for every address, or the ones still waiting) because the password expired while the run was waiting to send it.</param>
/// <param name="NotSaved">The record of sent reminders couldn't be saved at the end, so none go out until it is.</param>
public sealed record ReminderSummary(
    int Sent, int Failed, int Left, int AlreadySent, int NoAddress, int Scanned, bool Truncated, bool StoppedEarly,
    int PartlySent = 0, int Expired = 0, bool NotSaved = false);
