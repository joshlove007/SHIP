namespace Ship.Ldap.Client;

/// <summary>
/// Opens LDAP sessions to the directory: as the service account (its password from <see cref="BindPasswordFile"/>), or as
/// a user proving their password. Every session is encrypted (LDAPS or StartTLS) with the server's certificate checked.
/// </summary>
internal interface ILdapConnector
{
    /// <summary>A session bound as the service account.</summary>
    /// <exception cref="LdapResultException">The server refused the bind or the connection.</exception>
    Task<ILdapSession> OpenAsync(CancellationToken cancellationToken);

    /// <summary>
    /// A session bound as <paramref name="distinguishedName"/> with <paramref name="password"/>. Throws
    /// <see cref="LdapResultException"/> with <see cref="LdapResultCodes.InvalidCredentials"/> when the password is wrong.
    /// </summary>
    Task<ILdapSession> OpenAsUserAsync(string distinguishedName, string password, CancellationToken cancellationToken);
}
