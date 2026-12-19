namespace Ship.Core.Mail;

/// <summary>A value an email's wording can use, written <c>{Name}</c>.</summary>
/// <param name="Sample">What the preview and the test email show for it.</param>
/// <param name="Highlight">Shown large, like a code, when it's alone in a paragraph.</param>
/// <param name="Link">An address (http or https) the HTML version makes clickable.</param>
/// <param name="Secret">
/// A one-time code or a link with a token in it. It can't go in the subject, which mail apps show on lock screens and in
/// notifications, and which SHIP's own logs may name.
/// </param>
/// <param name="ButtonText">For a link alone in its paragraph: the HTML version shows it as a button with this text.</param>
public sealed record MailPlaceholder(string Name, string Description, string Sample, bool Highlight = false, bool Link = false, bool Secret = false, string? ButtonText = null)
{
    public string Token => "{" + Name + "}";
}
