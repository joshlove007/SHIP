using System.Globalization;
using System.Net;
using Ship.Broker.Core.OneTimeCodes;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>The messages sent when someone confirms a new recovery email, and the notice to the address it replaced.</summary>
public static class ContactMail
{
    private const string Style = "font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px";
    private const string CodeStyle = "font-size:28px;font-weight:700;letter-spacing:6px;font-family:Consolas,monospace;margin:24px 0";
    private const string IgnoreText = "Never share this code with anyone; nobody from IT will ask for it.";

    /// <summary>A code for a signed-in user who wants <paramref name="address"/> as their recovery email.</summary>
    public static BrokerMail ProfileCode(DirectoryAccount account, string address, IssuedCode code)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(code);
        var minutes = (int)OneTimeCodeService.Lifetime.TotalMinutes;
        var text =
            $"Hi {account.DisplayName},\n\n" +
            $"You asked to use this address as the recovery email of the account {account.SamAccountName}. To confirm it, enter this code in My profile:\n\n" +
            $"    {code.Code}\n\n" +
            $"The code works once and expires in {minutes} minutes.\n\n" +
            $"If you didn't ask for this, you can ignore this email: nothing changes until the code is entered. {IgnoreText}\n";
        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(account.DisplayName)},</p>" +
            $"<p>You asked to use this address as the recovery email of the account <strong>{WebUtility.HtmlEncode(account.SamAccountName)}</strong>. To confirm it, enter this code in My profile:</p>" +
            $"<p style=\"{CodeStyle}\">{code.Code}</p>" +
            $"<p>The code works once and expires in {minutes} minutes.</p>" +
            $"<p style=\"color:#475569\">If you didn't ask for this, you can ignore this email: nothing changes until the code is entered. {IgnoreText}</p>" +
            "</div>";
        return new BrokerMail(address, "Confirm your new recovery email", text, html);
    }

    /// <summary>A code for someone creating an account with <paramref name="address"/> as its recovery email.</summary>
    public static BrokerMail RegistrationCode(string address, IssuedCode code)
    {
        ArgumentNullException.ThrowIfNull(code);
        var minutes = (int)OneTimeCodeService.Lifetime.TotalMinutes;
        var text =
            "Hi,\n\n" +
            "Someone is creating an account and gave this address as its recovery email. If that was you, enter this code on the Create an account page:\n\n" +
            $"    {code.Code}\n\n" +
            $"The code works once and expires in {minutes} minutes.\n\n" +
            $"If it wasn't you, you can ignore this email: no account is created and this address isn't used. {IgnoreText}\n";
        var html =
            $"<div style=\"{Style}\">" +
            "<p>Hi,</p>" +
            "<p>Someone is creating an account and gave this address as its recovery email. If that was you, enter this code on the Create an account page:</p>" +
            $"<p style=\"{CodeStyle}\">{code.Code}</p>" +
            $"<p>The code works once and expires in {minutes} minutes.</p>" +
            $"<p style=\"color:#475569\">If it wasn't you, you can ignore this email: no account is created and this address isn't used. {IgnoreText}</p>" +
            "</div>";
        return new BrokerMail(address, "Your code to create an account", text, html);
    }

    /// <summary>Tells <paramref name="previous"/> that it's no longer the account's recovery email.</summary>
    /// <param name="current">The new address (shown partly hidden), null when it was removed.</param>
    /// <param name="currentKnown">False when the change only partly went through and the new value couldn't be read back.</param>
    public static BrokerMail RecoveryEmailChanged(DirectoryAccount account, string previous, string? current, bool currentKnown, DateTimeOffset changedAt)
    {
        ArgumentNullException.ThrowIfNull(account);
        var when = changedAt.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var removed = currentKnown && string.IsNullOrWhiteSpace(current);
        var what = !currentKnown
            ? $"The recovery email of the account {account.SamAccountName} may have been changed on {when}."
            : removed
                ? $"The recovery email of the account {account.SamAccountName} was removed on {when}. Password reset codes won't be sent to this address any more."
                : $"The recovery email of the account {account.SamAccountName} was changed on {when}. Password reset codes now go to {Mask(current!)} instead of this address.";
        const string advice = "If that was you, there's nothing else to do. If it wasn't, someone may be using your account: change your password and contact your administrator right away.";
        var text = $"Hi {account.DisplayName},\n\n{what}\n\n{advice}\n";
        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(account.DisplayName)},</p>" +
            $"<p>{WebUtility.HtmlEncode(what)}</p>" +
            "<p>If that was you, there's nothing else to do. If it wasn't, someone may be using your account: <strong>change your password and contact your administrator right away</strong>.</p>" +
            "</div>";
        return new BrokerMail(previous, removed ? "Your recovery email was removed" : "Your recovery email was changed", text, html);
    }

    /// <summary>"j***@example.net": enough for the owner to recognize, not enough to hand the address to whoever reads the old mailbox.</summary>
    internal static string Mask(string address)
    {
        var at = address.LastIndexOf('@');
        return at < 1 ? "***" : $"{address[0]}***{address[at..]}";
    }
}
