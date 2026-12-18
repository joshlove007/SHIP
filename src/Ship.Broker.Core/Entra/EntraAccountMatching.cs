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
    /// no account is refused rather than tried by name.
    /// </summary>
    OnPremisesSidOrUserPrincipalName,

    /// <summary>By the token's user principal name (<c>upn</c>, else <c>preferred_username</c>) matched to <c>userPrincipalName</c>.</summary>
    UserPrincipalName,
}
