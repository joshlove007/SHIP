namespace Ship.Broker.Core.Entra;

/// <summary>
/// What the broker reads about the AD account an Entra token maps to. A password sign-in gets these checks from Windows
/// (the logon fails); an Entra sign-in never logs on to AD, so the broker checks them itself.
/// </summary>
/// <param name="AccountExpires">When the account expires (<c>accountExpires</c>), or null when it never does.</param>
/// <param name="LockedOut">Locked out by the domain's lockout policy (UF_LOCKOUT in msDS-User-Account-Control-Computed).</param>
/// <param name="PasswordExpired">The password is past its maximum age (UF_PASSWORD_EXPIRED in msDS-User-Account-Control-Computed).</param>
/// <param name="MustChangePassword">The password must be changed at next sign-in (<c>pwdLastSet</c> = 0).</param>
/// <param name="AdminCount">The account's <c>adminCount</c> (1 for accounts AD protects through AdminSDHolder).</param>
/// <param name="GroupSids">Every group the account is in, nested ones included (<c>tokenGroups</c>); null when it couldn't be read.</param>
public sealed record EntraAccountState(
    DateTimeOffset? AccountExpires,
    bool LockedOut,
    bool PasswordExpired,
    bool MustChangePassword,
    int AdminCount,
    IReadOnlyList<string>? GroupSids);