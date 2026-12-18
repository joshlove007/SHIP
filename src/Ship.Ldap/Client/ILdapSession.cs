namespace Ship.Ldap.Client;

/// <summary>One bound LDAP connection. Errors from the server come back as <see cref="LdapResultException"/>.</summary>
internal interface ILdapSession : IDisposable
{
    /// <summary>
    /// Entries under <paramref name="baseDn"/> matching <paramref name="filter"/>, paged, stopping after
    /// <paramref name="sizeLimit"/> entries (0 for no limit beyond the server's). Continuation references are skipped.
    /// A <paramref name="baseDn"/> of "" reads the root DSE.
    /// </summary>
    Task<IReadOnlyList<LdapEntry>> SearchAsync(
        string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit, CancellationToken cancellationToken);

    Task ModifyAsync(string distinguishedName, IReadOnlyList<LdapModification> modifications, LdapControl? control, CancellationToken cancellationToken);

    Task AddAsync(string distinguishedName, IReadOnlyList<LdapModification> attributes, CancellationToken cancellationToken);

    Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken);

    /// <summary>
    /// The Password Modify extended operation (RFC 3062): sets <paramref name="userDn"/>'s password, checking
    /// <paramref name="oldPassword"/> when it's given. The server hashes it and applies its password policy.
    /// </summary>
    Task PasswordModifyAsync(string userDn, string? oldPassword, string newPassword, CancellationToken cancellationToken);
}
