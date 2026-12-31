using System.Text.RegularExpressions;

namespace Ship.Portal.Components.Settings;

/// <summary>
/// Which help texts put their background behind "Learn more". Only the ones listed here: a text that warns of a risk, says
/// what turning something off does or what runs with the broker's own rights is always shown whole, and so is any text
/// nobody has looked at yet.
/// </summary>
internal static partial class HelpText
{
    /// <summary>
    /// The texts that may be cut, each whole. After the first sentence, each only explains. An edit to one of them makes it show
    /// whole again until someone has read it and copied it here.
    /// </summary>
    internal static readonly string[] Foldable =
    [
        "Never read or shown on the group, computer and OU pages or in the All attributes tab, for example attributes holding personal data. Passwords, security answers and authenticator secrets are never read anyway, and LAPS passwords and BitLocker keys only by their own Show buttons on computer pages, which leave hidden attributes out too.",
        "Set on every object made from this template. Only plain descriptive attributes are allowed (for users: description, title, department, company, office, phone, address and the like); each value is checked against the schema.",
        "Copied from the original user when an admin uses Copy, and shown so they can be changed first. Names, sign-in names, email, phone numbers, passwords, recovery details, photos and other identity attributes are never copied.",
        "Parents see My family: their kids' last sign-in, setting a new password, pausing the account and granting more time. Each change runs as the parent, so give the parents' group the Family preset with Delegate control on the kids' OUs.",
        "The History tab on object pages: when each attribute last changed, on which domain controller and how often, and which group members were added or removed. Read from Active Directory's replication metadata with the admin's own permissions. Values of secrets are never shown, only that they changed.",
        "Users and computers nobody signed in to for at least this many days. Active Directory updates the replicated sign-in time only every 9 to 14 days, so SHIP asks every domain controller where that's quick, and says which it used.",
        "Export lists and query results as CSV or LDIF, and import CSV files that create users or change objects. Imports always start with a preview, and everything runs with the signed-in admin's own Active Directory permissions.",
        "Attributes that change how an account signs in (sign-in names, account flags, delegation, service principal names, logon hours and the like), links such as manager, and the recovery email can't be listed. Read-only and hidden attributes are refused too.",
        "Lets this app read the people and groups it may see (the same ones as its sign-in: who may sign in, and its group filter) with its own client secret, for apps that keep their own user list. Read-only. Off unless you turn it on, and turning it off ends access at once.",
        "Lets admins create, change and delete fine-grained password policies and choose who they apply to, with a recent sign-in. Active Directory's own permissions still decide (by default only Domain Admins can). When off, the Password policies page only shows them.",
        "When someone signed in changes their password, the checklist shows the rules of the fine-grained password policy that applies to them (read by the broker, without the policy's name). The helpdesk's new passwords follow the policy of the user they help the same way. When off, everyone sees the domain's rules. The domain controller checks the real ones either way.",
        "A link in security emails (password changed or reset, recovery email changed, new sign-in and the like) that signs the account out of SHIP everywhere when someone didn't make the change. It points to the portal address set under Notifications.",
    ];

    public static (string First, string? More) Split(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (Foldable.Contains(text, StringComparer.Ordinal) && SentenceEnd().Match(text) is { Success: true } end)
        {
            return (text[..end.Index].TrimEnd(), text[end.Index..].TrimStart());
        }

        return (text, null);
    }

    // The space after a sentence's full stop or question mark, before the next one's capital or quote. Not after "e.g." or "i.e.".
    [GeneratedRegex(@"(?<=[.?!])(?<!\be\.g\.)(?<!\bi\.e\.)\s+(?=[A-Z""])")]
    private static partial Regex SentenceEnd();
}
