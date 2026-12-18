namespace Ship.Ldap.Client;

/// <summary>One bound LDAP connection. Errors from the server come back as <see cref="LdapResultException"/>.</summary>
internal interface ILdapSession : IDisposable
{
    /// <summary>For a session bound as a user: what the password policy control said about the bind, if the server sent one.</summary>
    PasswordPolicyResponse? BindPolicy => null;

    /// <summary>
    /// Entries under <paramref name="baseDn"/> matching <paramref name="filter"/>, paged, stopping after
    /// <paramref name="sizeLimit"/> entries (0 for no limit beyond the server's). Continuation references are skipped.
    /// A <paramref name="baseDn"/> of "" reads the root DSE.
    /// </summary>
    Task<IReadOnlyList<LdapEntry>> SearchAsync(
        string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit, CancellationToken cancellationToken);

    /// <summary>
    /// Like <see cref="SearchAsync"/> without a size limit, handing each entry to <paramref name="onEntry"/> as it arrives
    /// (page by page) instead of collecting them all; stops when it returns false.
    /// </summary>
    async Task SearchEachAsync(
        string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, Func<LdapEntry, bool> onEntry, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onEntry);
        foreach (var entry in await SearchAsync(baseDn, scope, filter, attributes, 0, cancellationToken))
        {
            if (!onEntry(entry))
            {
                return;
            }
        }
    }

    Task ModifyAsync(string distinguishedName, IReadOnlyList<LdapModification> modifications, LdapControl? control, CancellationToken cancellationToken);

    Task AddAsync(string distinguishedName, IReadOnlyList<LdapModification> attributes, CancellationToken cancellationToken);

    Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken);

    /// <summary>
    /// The Password Modify extended operation (RFC 3062): sets <paramref name="userDn"/>'s password, checking
    /// <paramref name="oldPassword"/> when it's given. The server hashes it and applies its password policy.
    /// </summary>
    Task PasswordModifyAsync(string userDn, string? oldPassword, string newPassword, CancellationToken cancellationToken);
}
