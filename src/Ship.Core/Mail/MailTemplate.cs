namespace Ship.Core.Mail;

/// <summary>One email SHIP sends: its default wording, the placeholders it may use and the ones it must use.</summary>
/// <param name="Required">Placeholders the body can't do without, such as <c>Code</c> in a code email.</param>
public sealed record MailTemplate(
    MailTemplateKind Kind,
    string Title,
    string Description,
    string DefaultSubject,
    string DefaultBody,
    IReadOnlyList<MailPlaceholder> Placeholders,
    IReadOnlyList<string> Required)
{
    public MailPlaceholder? Find(string name) => Placeholders.FirstOrDefault(placeholder => string.Equals(placeholder.Name, name, StringComparison.Ordinal));

    /// <summary>The sample value of every placeholder, for the preview and the test email.</summary>
    public IReadOnlyDictionary<string, string?> Samples => Placeholders.ToDictionary(placeholder => placeholder.Name, placeholder => (string?)placeholder.Sample, StringComparer.Ordinal);
}
