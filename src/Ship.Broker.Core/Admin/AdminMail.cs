using System.Globalization;
using System.Net;

namespace Ship.Broker.Core.Admin;

/// <summary>The message telling a user that an admin reset their password. It never contains the password.</summary>
public static class AdminMail
{
    private const string Style = "font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px";

    /// <param name="admin">The admin's display name, so the user can tell a reset they asked for from one they didn't.</param>
    /// <param name="mustChange">Whether they'll be asked to choose their own password when they sign in.</param>
    public static BrokerMail PasswordReset(DirectoryAccount account, string address, string admin, DateTimeOffset resetAt, bool mustChange)
    {
        ArgumentNullException.ThrowIfNull(account);
        var when = resetAt.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var what = $"An administrator ({admin}) reset the password of the account {account.SamAccountName} on {when}. This email doesn't contain the new password: you get it from them.";
        var next = mustChange ? " When you sign in with it, you'll be asked to choose your own." : string.Empty;
        const string advice = "If you didn't expect this, contact your administrator right away, and don't give your password to anyone who asks for it.";
        var text = $"Hi {account.DisplayName},\n\n{what}{next}\n\n{advice}\n";
        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(account.DisplayName)},</p>" +
            $"<p>{WebUtility.HtmlEncode(what + next)}</p>" +
            "<p>If you didn't expect this, <strong>contact your administrator right away</strong>, and don't give your password to anyone who asks for it.</p>" +
            "</div>";
        return new BrokerMail(address, "Your password was reset by an administrator", text, html);
    }
}
