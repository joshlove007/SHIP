using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// Builds the emails SHIP sends from their wording: the admin's (<see cref="MailTemplatesPolicy"/>) where it was changed,
/// SHIP's own otherwise. Every feature that sends mail uses it, so it never depends on the Emails section being usable:
/// when that section is refused, or a saved wording can't be used, SHIP's own wording goes out, so codes and notices
/// keep working.
/// </summary>
public sealed partial class MailComposer(
    IOptionsMonitor<MailTemplatesPolicy> policy, PortalAddress portal, SecureAccount.SecureAccountLinks links, ILogger<MailComposer> logger)
{
    // Why the Emails section was last refused, once that's been logged: a refusal is logged with the first email it changes,
    // not with every one, and again once the section was usable in between or is refused for another reason.
    private string? _refusalLogged;

    /// <summary>
    /// The value of <c>{SecureLink}</c> in a notice to <paramref name="account"/>'s owner: a "Wasn't me" link of its own, or
    /// null when those are off or there's no portal address (the paragraph then isn't sent).
    /// </summary>
    public string? SecureLinkFor(DirectoryAccount account) => links.LinkFor(account)?.AbsoluteUri;

    /// <summary>Whether the admin changed the wording of <paramref name="kind"/> (and the Emails section can be used).</summary>
    public bool IsChanged(MailTemplateKind kind) =>
        Current(kind)?.Find(kind) is { } custom && (!string.IsNullOrWhiteSpace(custom.Subject) || !string.IsNullOrWhiteSpace(custom.Body));

    /// <param name="values">The placeholders' values. <c>{PortalAddress}</c> comes from <see cref="PortalAddress"/>.</param>
    /// <param name="defaultSubject">The subject when the admin didn't change it, for emails whose own subject depends on what happened.</param>
    public BrokerMail Compose(MailTemplateKind kind, string to, IReadOnlyDictionary<string, string?> values, string? defaultSubject = null)
    {
        ArgumentNullException.ThrowIfNull(values);
        var rendered = Render(kind, values, defaultSubject);
        return new BrokerMail(to, rendered.Subject, rendered.Text, rendered.Html);
    }

    /// <summary>The email filled in, without an address (the test email adds its own).</summary>
    public RenderedMail Render(MailTemplateKind kind, IReadOnlyDictionary<string, string?> values, string? defaultSubject = null)
    {
        ArgumentNullException.ThrowIfNull(values);
        var template = MailTemplates.Get(kind);
        var custom = Current(kind)?.Find(kind);
        var subject = custom?.Subject;
        var body = custom?.Body;
        // Checked when saved and when policy.json is read; checked again here so nothing unchecked is ever sent.
        if (custom is not null && (MailTemplateText.SubjectProblem(template, subject) ?? MailTemplateText.BodyProblem(template, body)) is { } problem)
        {
            LogUnusable(logger, kind.ToString(), $"its saved wording can't be used ({problem})");
            subject = body = null;
        }

        var all = new Dictionary<string, string?>(values, StringComparer.Ordinal) { [MailTemplates.PortalAddress] = portal.Current?.AbsoluteUri.TrimEnd('/') };
        if (string.IsNullOrWhiteSpace(subject))
        {
            subject = defaultSubject;
        }

        return MailTemplateText.Render(template, subject, body, all);
    }

    /// <summary>The Emails section, or null when it's refused (logged once per refusal, see <see cref="_refusalLogged"/>).</summary>
    private MailTemplatesPolicy? Current(MailTemplateKind kind)
    {
        try
        {
            var current = policy.CurrentValue;
            Volatile.Write(ref _refusalLogged, null);
            return current;
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException)
        {
            // Events 3006 and 8007 already say why when policy.json is read; this says what it means for the emails.
            if (!string.Equals(Interlocked.Exchange(ref _refusalLogged, ex.Message), ex.Message, StringComparison.Ordinal))
            {
                LogUnusable(logger, kind.ToString(), "the Emails settings can't be used (events 3006 and 8007 say why), so every email uses SHIP's own wording until they're fixed");
            }

            return null;
        }
    }

    [LoggerMessage(EventId = 6312, Level = LogLevel.Warning, Message = "SHIP's own wording of the email {Mail} was sent: {Reason}.")]
    private static partial void LogUnusable(ILogger logger, string mail, string reason);
}
