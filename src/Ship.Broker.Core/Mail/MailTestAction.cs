using System.Net.Mail;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Mail;

/// <summary>"Send test email" on the Mail settings: sends a message with the saved settings and reports the server's answer.</summary>
public sealed partial class MailTestAction(IBrokerMailer mailer, ILogger<MailTestAction> logger) : ISettingsAction
{
    public const string Key = "send-test-email";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    public string Section => MailPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Send test email", "Sends a message with the saved settings, so you can check them.", "Send it to", "email");

    public async Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (!MailAddress.TryCreate(input, out var address))
        {
            return new SettingsActionResult(false, "Enter an email address to send the test to.");
        }

        var name = admin.Account.SamAccountName;
        if (!mailer.IsConfigured)
        {
            LogFailed(logger, null, name, address.Address, "mail isn't set up");
            return new SettingsActionResult(false,
                "Mail isn't set up yet. Save the server and the sender address first, and the password if the server needs a sign-in.");
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(Timeout);
            await mailer.SendAsync(
                new BrokerMail(
                    address.Address,
                    "SHIP test message",
                    $"This is a test message from the SHIP broker on {Environment.MachineName}, sent by {name} from Settings. If you can read it, mail works.\n"),
                timeout.Token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // The admin needs the server's own words (a certificate or sign-in problem, say) to fix the settings.
            var reason = ex is OperationCanceledException ? "The mail server didn't answer in time." : ex.Message;
            LogFailed(logger, ex, name, address.Address, reason);
            return new SettingsActionResult(false, $"Sending failed: {reason}");
        }

        LogSent(logger, name, address.Address);
        return new SettingsActionResult(true, $"Sent to {address.Address}. Check the inbox (and the spam folder).");
    }

    [LoggerMessage(EventId = 8005, Level = LogLevel.Information, Message = "Admin {Admin} sent a test email to {Address}.")]
    private static partial void LogSent(ILogger logger, string admin, string address);

    [LoggerMessage(EventId = 8006, Level = LogLevel.Warning, Message = "Test email refused for {Admin} to {Address}: {Reason}.")]
    private static partial void LogFailed(ILogger logger, Exception? exception, string admin, string address, string reason);
}
