using System.Net;

namespace Ship.Broker.Core.SecureAccount;

/// <summary>Adds the "Wasn't me" link to a security email.</summary>
public static class SecureAccountMail
{
    /// <summary>
    /// The mail with a closing paragraph that offers <paramref name="link"/>, or the mail unchanged when there is no link.
    /// The link is only for the account's owner, so it goes only into mail sent to them.
    /// </summary>
    public static BrokerMail WithLink(BrokerMail mail, Uri? link)
    {
        ArgumentNullException.ThrowIfNull(mail);
        if (link is null)
        {
            return mail;
        }

        var url = link.AbsoluteUri;
        const string Lead = "Wasn't you? Secure your account: this link signs you out of SHIP everywhere, then change your password right away.";
        var text = mail.TextBody.TrimEnd('\n') + $"\n\n{Lead}\n{url}\n";
        var paragraph =
            "<p style=\"margin-top:24px\"><strong>Wasn't you?</strong> " +
            $"<a href=\"{WebUtility.HtmlEncode(url)}\">Secure your account</a>: this signs you out of SHIP everywhere. Then change your password right away.</p>";
        var html = mail.HtmlBody is { } body && body.EndsWith("</div>", StringComparison.Ordinal)
            ? body[..^"</div>".Length] + paragraph + "</div>"
            : (mail.HtmlBody ?? string.Empty) + paragraph;
        return mail with { TextBody = text, HtmlBody = html };
    }
}
