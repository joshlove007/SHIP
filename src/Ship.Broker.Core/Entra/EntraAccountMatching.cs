namespace Ship.Broker.Core.Entra;

/// <summary>How the broker finds the AD account behind an Entra ID token.</summary>
public enum EntraAccountMatching
{
    /// <summary>
    /// By the token's <c>onprem_sid</c> claim, the AD objectSid that Entra Connect synced. Accounts that aren't synced from
    /// this domain can't sign in. The safest choice.
    /// </summary>
    OnPremisesSid,

    /// <summary>
    /// By <c>onprem_sid</c> when the token has it; only when it doesn't, by the user principal name. A token whose SID matches
    /// no account is refused rather than tried by name. Name matching needs <see cref="EntraSignInPolicy.AllowedGroups"/>
    /// and never reaches protected or SHIP admin accounts.
    /// </summary>
    OnPremisesSidOrUserPrincipalName,

    /// <summary>
    /// By the token's <c>upn</c> claim matched exactly to <c>userPrincipalName</c> (never <c>preferred_username</c>, which
    /// the user can influence). Needs <see cref="EntraSignInPolicy.AllowedGroups"/> and never reaches protected or SHIP admin
    /// accounts.
    /// </summary>
    UserPrincipalName,
}
