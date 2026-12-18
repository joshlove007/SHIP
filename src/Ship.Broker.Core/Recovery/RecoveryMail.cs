using System.Globalization;
using System.Net;
using Ship.Broker.Core.OneTimeCodes;

namespace Ship.Broker.Core.Recovery;

/// <summary>The messages recovery sends to an account's recovery email.</summary>
public static class RecoveryMail
{
    private const string Style = "font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px";

    public static BrokerMail Code(RecoveryAccount account, IssuedCode code)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(code);
        var name = account.Account.DisplayName;
        var minutes = (int)OneTimeCodeService.Lifetime.TotalMinutes;
        var text =
            $"Hi {name},\n\n" +
            $"Someone asked to reset the password of the account {account.Account.SamAccountName}. If that was you, enter this code on the password reset page:\n\n" +
            $"    {code.Code}\n\n" +
            $"The code works once and expires in {minutes} minutes.\n\n" +
            "If you didn't ask for this, you can ignore this email: your password hasn't changed. Never share this code with anyone; nobody from IT will ask for it.\n";
        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(name)},</p>" +
            $"<p>Someone asked to reset the password of the account <strong>{WebUtility.HtmlEncode(account.Account.SamAccountName)}</strong>. If that was you, enter this code on the password reset page:</p>" +
            $"<p style=\"font-size:28px;font-weight:700;letter-spacing:6px;font-family:Consolas,monospace;margin:24px 0\">{code.Code}</p>" +
            $"<p>The code works once and expires in {minutes} minutes.</p>" +
            "<p style=\"color:#475569\">If you didn't ask for this, you can ignore this email: your password hasn't changed. Never share this code with anyone; nobody from IT will ask for it.</p>" +
            "</div>";
        return new BrokerMail(account.RecoveryEmail!, "Your password reset code", text, html);
    }

    public static BrokerMail ResetNotice(RecoveryAccount account, DateTimeOffset resetAt)
    {
        ArgumentNullException.ThrowIfNull(account);
        var name = account.Account.DisplayName;
        var when = resetAt.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var text =
            $"Hi {name},\n\n" +
            $"The password of the account {account.Account.SamAccountName} was reset on {when} using a code sent to this address.\n\n" +
            "If that was you, there's nothing else to do. If it wasn't, contact your administrator right away.\n";
        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(name)},</p>" +
            $"<p>The password of the account <strong>{WebUtility.HtmlEncode(account.Account.SamAccountName)}</strong> was reset on {when} using a code sent to this address.</p>" +
            "<p>If that was you, there's nothing else to do. If it wasn't, <strong>contact your administrator right away</strong>.</p>" +
            "</div>";
        return new BrokerMail(account.RecoveryEmail!, "Your password was reset", text, html);
    }
}
