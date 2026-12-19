using System.Net.Mail;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Core.Mail;
using Ship.Core.Profile;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// "Send me a test" on the Emails settings: sends one email, with its saved wording and sample values, to the admin's own
/// email address (their mail, or else their recovery email), so it can't be used to send SHIP's emails to anyone else.
/// </summary>
public sealed partial class MailTemplateTestAction(IAccountDirectory directory, IBrokerMailer mailer, MailComposer composer, ILogger<MailTemplateTestAction> logger)
    : ISettingsAction
{
    public const string SubjectPrefix = "[Test] ";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    public string Section => MailTemplatesPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        MailTemplates.TestActionKey, "Send me a test", "Sends the email as saved, with sample values, to your own email address.");

    public async Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var name = admin.Account.SamAccountName;
        if (MailTemplates.Find(input) is not { } template)
        {
            LogRefused(logger, null, name, "(unknown)", "no such email");
            return new SettingsActionResult(false, "Pick one of the emails SHIP sends.");
        }

        var mail = template.Kind.ToString();
        if (!mailer.IsConfigured)
        {
            LogRefused(logger, null, name, mail, "mail isn't set up");
            return new SettingsActionResult(false, "Mail isn't set up yet. Set it up under Mail first.");
        }

        string? address;
        try
        {
            var profile = await directory.ReadProfileAsUserAsync(admin.Account, cancellationToken);
            address = new[] { profile.Mail, profile.RecoveryEmail }
                .Select(candidate => candidate?.Trim())
                .FirstOrDefault(candidate => candidate is { Length: > 0 } && ProfileFields.IsEmailAddress(candidate) && MailAddress.TryCreate(candidate, out _));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogRefused(logger, ex, name, mail, "your account couldn't be read");
            return new SettingsActionResult(false, "Your email address couldn't be read. Try again in a moment.");
        }

        if (address is null)
        {
            LogRefused(logger, null, name, mail, "the admin's account has no email address");
            return new SettingsActionResult(false,
                "Your account has no email address to send the test to. Add one (or a recovery email in My profile), or use Send test email under Mail.");
        }

        var rendered = composer.Render(template.Kind, template.Samples);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(Timeout);
            await mailer.SendAsync(new BrokerMail(address, SubjectPrefix + rendered.Subject, rendered.Text, rendered.Html), timeout.Token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            var reason = ex is OperationCanceledException ? "The mail server didn't answer in time." : ex.Message;
            LogRefused(logger, ex, name, mail, reason);
            return new SettingsActionResult(false, $"Sending failed: {reason}");
        }

        LogSent(logger, name, mail, address);
        return new SettingsActionResult(true, $"Sent \"{template.Title}\" to {address}. Check the inbox (and the spam folder).");
    }

    [LoggerMessage(EventId = 6310, Level = LogLevel.Information, Message = "Admin {Admin} sent a test of the email {Mail} to {Address}.")]
    private static partial void LogSent(ILogger logger, string admin, string mail, string address);

    [LoggerMessage(EventId = 6311, Level = LogLevel.Warning, Message = "Test of the email {Mail} refused for {Admin}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, Exception? exception, string admin, string mail, string reason);
}
