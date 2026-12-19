using System.Globalization;
using System.Net;
using Ship.Broker.Core.OneTimeCodes;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>The messages the helpdesk sends to a user's recovery email: a code to read back, and a "set your password" link.</summary>
public static class HelpdeskMail
{
    private const string Style = "font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px";

    /// <param name="helpdesk">The helpdesk user's display name, so the user can tell a call they made from one they didn't.</param>
    public static BrokerMail Code(DirectoryAccount account, string address, IssuedCode code, string helpdesk)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(code);
        var minutes = (int)OneTimeCodeService.Lifetime.TotalMinutes;
        var what = $"{helpdesk} from the helpdesk wants to check it's really you they're talking to about the account {account.SamAccountName}.";
        const string ask = "If you're talking to them right now, read them this code:";
        var expiry = $"It works once and expires in {minutes} minutes.";
        const string warning = "If you didn't contact the helpdesk, don't give this code to anyone, and tell your administrator: someone may be pretending to be you.";
        var text = $"Hi {account.DisplayName},\n\n{what} {ask}\n\n    {code.Code}\n\n{expiry}\n\n{warning}\n";
        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(account.DisplayName)},</p>" +
            $"<p>{WebUtility.HtmlEncode(what)} {ask}</p>" +
            $"<p style=\"font-size:28px;font-weight:700;letter-spacing:6px;font-family:Consolas,monospace;margin:24px 0\">{code.Code}</p>" +
            $"<p>{expiry}</p>" +
            $"<p style=\"color:#475569\">{WebUtility.HtmlEncode(warning)}</p>" +
            "</div>";
        return new BrokerMail(address, "Your helpdesk verification code", text, html);
    }

    /// <param name="link">The full address of the link, with the token.</param>
    public static BrokerMail Link(DirectoryAccount account, string address, string link, DateTimeOffset expiresAt, string helpdesk)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(link);
        var until = expiresAt.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var what = $"{helpdesk} from the helpdesk sent you a link to choose a new password for the account {account.SamAccountName}.";
        var expiry = $"It works once, until {until}. Nobody else, not even the helpdesk, will know the password you choose.";
        const string warning = "If you didn't ask the helpdesk for this, don't open the link, and tell your administrator.";
        var text = $"Hi {account.DisplayName},\n\n{what}\n\n    {link}\n\n{expiry}\n\n{warning}\n";
        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(account.DisplayName)},</p>" +
            $"<p>{WebUtility.HtmlEncode(what)}</p>" +
            $"<p style=\"margin:24px 0\"><a href=\"{WebUtility.HtmlEncode(link)}\" style=\"background:#2563eb;color:#ffffff;padding:12px 20px;border-radius:6px;text-decoration:none;font-weight:600\">Choose a new password</a></p>" +
            $"<p>{WebUtility.HtmlEncode(expiry)}</p>" +
            $"<p style=\"color:#475569\">{WebUtility.HtmlEncode(warning)}</p>" +
            "</div>";
        return new BrokerMail(address, "Choose a new password", text, html);
    }
}
