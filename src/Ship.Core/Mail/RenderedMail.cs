namespace Ship.Core.Mail;

/// <summary>An email's subject, plain text and HTML, filled in.</summary>
public sealed record RenderedMail(string Subject, string Text, string Html)
{
    // Bodies can hold one-time codes.
    public override string ToString() => $"{nameof(RenderedMail)} {{ Subject = {Subject} }}";
}
