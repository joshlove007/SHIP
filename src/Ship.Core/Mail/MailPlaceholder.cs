namespace Ship.Core.Mail;

/// <summary>A value an email's wording can use, written <c>{Name}</c>.</summary>
/// <param name="Sample">What the preview and the test email show for it.</param>
/// <param name="Link">An address (http or https) the HTML version makes clickable.</param>
/// <param name="Highlight">
/// Shown large, like a code, when it's alone in a paragraph. Highlighted values (codes) can't go in the subject, which mail
/// apps show on lock screens and logs record.
/// </param>
public sealed record MailPlaceholder(string Name, string Description, string Sample, bool Highlight = false, bool Link = false)
{
    public string Token => "{" + Name + "}";
}
