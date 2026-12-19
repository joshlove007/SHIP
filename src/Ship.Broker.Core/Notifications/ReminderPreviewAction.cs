using System.Globalization;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Notifications;

/// <summary>"Preview reminders" on the Notifications settings: who would get a password expiry reminder now. Sends nothing.</summary>
public sealed partial class ReminderPreviewAction(ExpiryReminders reminders, ILogger<ReminderPreviewAction> logger) : ISettingsAction
{
    public const string Key = "preview-reminders";

    public string Section => NotificationsPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Preview reminders", "Lists who would get a password expiry reminder if they went out now, with the saved settings. Nothing is sent.");

    public async Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var preview = await reminders.PreviewAsync(cancellationToken);
        LogPreviewed(logger, admin.Account.SamAccountName, preview.Plan?.Due.Count ?? 0, preview.Refusal ?? "none");
        if (preview.Plan is not { } plan)
        {
            return new SettingsActionResult(false, $"No preview: {preview.Refusal}");
        }

        var message = plan.Due.Count switch
        {
            0 => "Nobody would get a reminder now.",
            1 => "1 person would get a reminder now.",
            var count => string.Create(CultureInfo.InvariantCulture, $"{count} people would get a reminder now."),
        };
        var notes = new List<string>();
        if (plan.Due.Count > ExpiryReminders.PreviewLines)
        {
            notes.Add(string.Create(CultureInfo.InvariantCulture, $"the first {ExpiryReminders.PreviewLines} are listed"));
        }

        if (plan.Deferred > 0)
        {
            notes.Add(string.Create(CultureInfo.InvariantCulture, $"{plan.Deferred} more are over the limit for one run and wait for the next"));
        }

        if (plan.AlreadySent > 0)
        {
            notes.Add(string.Create(CultureInfo.InvariantCulture, $"{plan.AlreadySent} already got this reminder"));
        }

        if (plan.NoAddress > 0)
        {
            notes.Add(string.Create(CultureInfo.InvariantCulture, $"{plan.NoAddress} have no address to send it to"));
        }

        if (plan.Truncated)
        {
            notes.Add(string.Create(CultureInfo.InvariantCulture, $"only the first {ExpiryReminders.MaxScanned} accounts were read"));
        }

        if (notes.Count > 0)
        {
            message += " " + char.ToUpperInvariant(notes[0][0]) + string.Join("; ", notes)[1..] + ".";
        }

        return new SettingsActionResult(true, message, preview.Lines);
    }

    [LoggerMessage(EventId = 6217, Level = LogLevel.Information, Message = "Admin {Admin} previewed password expiry reminders: {Count} would be sent (refused: {Refusal}).")]
    private static partial void LogPreviewed(ILogger logger, string admin, int count, string refusal);
}
