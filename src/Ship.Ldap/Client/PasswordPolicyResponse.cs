namespace Ship.Ldap.Client;

/// <summary>
/// What an OpenLDAP server with the ppolicy overlay said about a password in the password policy response control
/// (draft-behera-ldap-password-policy) sent back with a bind. <see cref="Malformed"/> when the control was there but
/// couldn't be read, which callers treat as "the password must be changed".
/// </summary>
internal sealed record PasswordPolicyResponse(int? TimeBeforeExpiration, int? GraceAuthNsRemaining, int? Error, bool Malformed = false)
{
    public const int PasswordExpired = 0;
    public const int AccountLocked = 1;
    public const int ChangeAfterReset = 2;

    /// <summary>The bind worked only on a grace login, or the password must be changed first (or the answer can't be read).</summary>
    public bool MustChange => Malformed || GraceAuthNsRemaining is not null || Error is PasswordExpired or ChangeAfterReset;
}