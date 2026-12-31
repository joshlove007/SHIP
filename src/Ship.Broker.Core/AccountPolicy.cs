namespace Ship.Broker.Core;

/// <summary>Which accounts may use SHIP at all. Every feature checks this before acting for an account.</summary>
public static class AccountPolicy
{
    // The built-in Administrator (500), Guest (501) and krbtgt (502) never sign in through SHIP. Administrator is the
    // classic password-spraying target because it never locks out.
    private static readonly HashSet<string> DeniedRids = ["500", "501", "502"];

    public static bool CanSignIn(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        var rid = account.Sid[(account.Sid.LastIndexOf('-') + 1)..];
        // The bind accounts "Connect an app" makes are for apps to look people up with, never for a person to sign in as.
        return account.IsEnabled && !account.SamAccountName.EndsWith('$') && !DeniedRids.Contains(rid) && !AppAccounts.Is(account);
    }
}
