using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// "Send reminders now" on the Notifications settings: starts a run of password expiry reminders in the background (the
/// same rules as the daily run, so nobody gets the same reminder twice). How it went is in the event log (event 6211).
/// </summary>
public sealed partial class ReminderRunAction(
    NotificationWorker worker, ExpiryReminders reminders, IBrokerMailer mailer, IOptionsMonitor<NotificationsPolicy> policy, ILogger<ReminderRunAction> logger) : ISettingsAction
{
    public const string Key = "send-reminders";

    public string Section => NotificationsPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Send reminders now", "Sends the password expiry reminders that are due now, in the background, with the saved settings. Nobody gets the same reminder twice.");

    public Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var name = admin.Account.SamAccountName;
        string? refusal = policy.CurrentOrNull() is not { } current ? "The Notifications settings can't be used. Fix them first."
            : !current.RemindersEnabled ? "Turn on password expiry reminders and save first."
            : !mailer.IsConfigured ? "Mail isn't set up yet. Set it up under Mail first."
            : reminders.IsRunning ? "Reminders are being sent right now. Check the broker's event log for how it went."
            : !worker.RequestReminders() ? "The broker's background work isn't running, so nothing can be sent. Restart the broker service."
            : null;
        LogAsked(logger, name, refusal ?? "started");
        return Task.FromResult(refusal is null
            ? new SettingsActionResult(true, "Sending the reminders that are due now. The broker's event log says how it went (event 6211).")
            : new SettingsActionResult(false, refusal));
    }

    [LoggerMessage(EventId = 6220, Level = LogLevel.Information, Message = "Admin {Admin} asked for password expiry reminders to go out now: {Outcome}.")]
    private static partial void LogAsked(ILogger logger, string admin, string outcome);
}
