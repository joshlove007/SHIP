using System.Globalization;
using System.Net;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// The security notices: what happened, to which account, when, from where (when the owner did it) or by whom (when an admin
/// did), and what to do if it wasn't expected. They never contain a password, code, answer or the new value of anything.
/// </summary>
public static class NotificationMail
{
    internal const string Style = "font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;color:#0f172a;max-width:520px";

    public static BrokerMail Security(SecurityNotice notice, NotificationContact contact, string address, NotificationsPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(notice);
        ArgumentNullException.ThrowIfNull(contact);
        ArgumentNullException.ThrowIfNull(policy);
        var account = contact.Account;
        var when = notice.At.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var name = account.SamAccountName;
        var by = notice.Admin is { } admin ? (notice.ByHelpdesk ? $" by the helpdesk ({admin})" : $" by an administrator ({admin})") : string.Empty;
        var from = notice.Admin is null && notice.ClientAddress is { } ip ? $" from {ip}" : string.Empty;
        var (subject, what) = notice.Kind switch
        {
            SecurityEvent.PasswordChanged => ("Your password was changed", $"The password of your account {name} was changed on {when}{from}."),
            SecurityEvent.RecoveryEmailChanged => ("Your recovery email was changed", $"The recovery email of your account {name} was changed or removed on {when}{from}."),
            SecurityEvent.MobileChanged => ("Your mobile phone number was changed", $"The mobile phone number of your account {name} was changed or removed on {when}{from}."),
            SecurityEvent.AuthenticatorAdded => ("An authenticator app was set up", $"An authenticator app was set up for your account {name} on {when}{from}. It now gives the codes your account asks for."),
            SecurityEvent.AuthenticatorRemoved => ("Your authenticator app was removed", $"The authenticator app of your account {name} was removed on {when}{from}, together with its recovery codes."),
            SecurityEvent.AuthenticatorReset => ("Your authenticator app was reset", $"The authenticator app of your account {name} was reset on {when}{by}. You'll set up a new one the next time you sign in, or in My profile."),
            SecurityEvent.RecoveryCodesReplaced => ("New recovery codes were made", $"New recovery codes were made for the authenticator app of your account {name} on {when}{from}. The old ones no longer work."),
            SecurityEvent.SecurityQuestionsSaved => ("Your security questions were changed", $"The security questions of your account {name} were saved on {when}{from}."),
            SecurityEvent.SecurityQuestionsCleared => ("Your security questions were cleared", $"The security questions of your account {name} were cleared on {when}{by}. You can set new ones in My profile."),
            SecurityEvent.AccountUnlocked => ("Your account was unlocked", $"Your account {name} was unlocked on {when}{by}."),
            SecurityEvent.NewSignIn => ("New sign-in to your account",
                $"Someone signed in to your account {name} on {when}{from} with a browser it hasn't been used with before{(notice.Browser is { } browser ? $" ({browser})" : string.Empty)}."),
            SecurityEvent.PasswordReset => ("Your password was reset", $"The password of your account {name} was reset on {when}{by}."),
            SecurityEvent.PasswordSetWithLink => ("Your password was set",
                $"The password of your account {name} was set on {when}{(notice.ClientAddress is { } owner ? $" from {owner}" : string.Empty)} with a set-password link{(notice.Admin is { } sender ? $" the helpdesk ({sender}) sent" : string.Empty)}."),
            _ => throw new ArgumentOutOfRangeException(nameof(notice), notice.Kind, "Not a security notice."),
        };

        var forgot = policy.Portal is { } portal ? new Uri(portal, "forgot").ToString() : null;
        var advice = notice.Admin is not null
            ? "If you didn't expect this, contact your administrator."
            : "If that was you, there's nothing else to do. If it wasn't, someone may be using your account: change your password right away" +
              (forgot is null ? string.Empty : " (or reset it if you can't sign in)") + " and contact your administrator.";
        var contactText = string.IsNullOrWhiteSpace(policy.ContactText) ? null : policy.ContactText.Trim();

        var text = $"Hi {account.DisplayName},\n\n{what}\n\n{advice}\n";
        if (forgot is not null && notice.Admin is null)
        {
            text += $"\n{forgot}\n";
        }

        if (contactText is not null)
        {
            text += $"\n{contactText}\n";
        }

        var html =
            $"<div style=\"{Style}\">" +
            $"<p>Hi {WebUtility.HtmlEncode(account.DisplayName)},</p>" +
            $"<p>{WebUtility.HtmlEncode(what)}</p>" +
            $"<p>{WebUtility.HtmlEncode(advice)}</p>" +
            (forgot is not null && notice.Admin is null ? $"<p><a href=\"{WebUtility.HtmlEncode(forgot)}\">{WebUtility.HtmlEncode(forgot)}</a></p>" : string.Empty) +
            (contactText is not null ? $"<p style=\"color:#475569\">{WebUtility.HtmlEncode(contactText)}</p>" : string.Empty) +
            "</div>";
        return new BrokerMail(address, subject, text, html);
    }

    /// <summary>
    /// "Edge on Windows" for a User-Agent header, or null. Only names from a fixed list come out, so nothing the browser
    /// (or anyone else) writes there ends up in an email.
    /// </summary>
    public static string? DescribeBrowser(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return null;
        }

        var browser =
            Has("Edg/") || Has("Edge/") ? "Edge"
            : Has("OPR/") || Has("Opera") ? "Opera"
            : Has("Firefox/") || Has("FxiOS/") ? "Firefox"
            : Has("Chrome/") || Has("CriOS/") ? "Chrome"
            : Has("Safari/") ? "Safari"
            : null;
        var system =
            Has("iPhone") || Has("iPad") ? "iOS"
            : Has("Android") ? "Android"
            : Has("Windows") ? "Windows"
            : Has("Mac OS X") || Has("Macintosh") ? "macOS"
            : Has("CrOS") ? "ChromeOS"
            : Has("Linux") ? "Linux"
            : null;
        return (browser, system) switch
        {
            (null, null) => null,
            ({ } b, null) => b,
            (null, { } s) => $"a browser on {s}",
            var (b, s) => $"{b} on {s}",
        };

        bool Has(string token) => userAgent.Contains(token, StringComparison.OrdinalIgnoreCase);
    }
}
