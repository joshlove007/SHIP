using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// The directory side of creating objects in the admin console. Everything runs as the admin (S4U), so Active Directory's
/// own permissions decide where each admin may create what; only the uniqueness check runs with the broker's rights, so
/// names held by objects the admin can't see still count. What is created, where, and with which values is decided by the
/// broker core; this only writes what it's given.
/// </summary>
public interface IAdminCreateDirectory
{
    /// <summary>False where objects can't be created safely (direct LDAP mode, which can't act as the admin).</summary>
    bool IsAvailable => true;

    /// <summary>The AD DNS domain first, then the forest's alternate UPN suffixes (uPNSuffixes on CN=Partitions).</summary>
    Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Objects found as the admin by distinguished name (exactly one or none) or by sAMAccountName (any number), for names
    /// that come from the broker policy, never from the portal.
    /// </summary>
    Task<IReadOnlyList<AdminEntry>> FindAsync(DirectoryAccount admin, AdminLookup lookup, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken);

    /// <summary>Which of the names are already used anywhere in the domain (or, for the name, in the container), checked with the broker's rights.</summary>
    Task<IReadOnlySet<AdminNameField>> FindNameClashesAsync(AdminNameQuery query, CancellationToken cancellationToken);

    /// <summary>Creates one object with all its attributes in one LDAP add, as the admin, and reads back its objectGUID.</summary>
    Task<AdminAddResult> AddAsync(DirectoryAccount admin, AdminNewEntry entry, CancellationToken cancellationToken);

    /// <summary>Sets a new user's first password as the admin (unicodePwd over the sealed connection).</summary>
    Task<AdminChangeOutcome> SetPasswordAsync(DirectoryAccount admin, Guid target, string password, CancellationToken cancellationToken);

    /// <summary>
    /// Finishes a new user in one modify: swaps userAccountControl from exactly <paramref name="currentFlags"/> to
    /// <paramref name="newFlags"/>, and with <paramref name="mustChangePassword"/> sets pwdLastSet to 0.
    /// </summary>
    Task<AdminChangeOutcome> FinishUserAsync(DirectoryAccount admin, Guid target, int currentFlags, int newFlags, bool mustChangePassword, CancellationToken cancellationToken);

    /// <summary>Adds ADUC's "protect from accidental deletion" entry: Everyone is denied Delete and Delete subtree on the object.</summary>
    Task<AdminChangeOutcome> ProtectFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken);

    /// <summary>
    /// Adds the entry ADUC adds on the parent of a protected object: Everyone is denied Delete all child objects, since
    /// Active Directory lets that right on the parent delete an object whatever the object's own entries say.
    /// </summary>
    Task<AdminChangeOutcome> DenyChildDeletionAsync(DirectoryAccount admin, Guid parent, CancellationToken cancellationToken);

    /// <summary>Deletes an object (without children) as the admin, to undo a creation that didn't finish.</summary>
    Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken);
}

/// <summary>How <see cref="IAdminCreateDirectory.FindAsync"/> looks an object up.</summary>
public sealed record AdminLookup(string? DistinguishedName, string? SamAccountName)
{
    public static AdminLookup ByDistinguishedName(string distinguishedName) => new(distinguishedName, null);

    public static AdminLookup BySamAccountName(string samAccountName) => new(null, samAccountName);
}

/// <summary>The names a uniqueness check covers.</summary>
public enum AdminNameField
{
    /// <summary>The RDN value in the container (cn, or ou for OUs).</summary>
    Name,
    SamAccountName,
    UserPrincipalName,
    Mail,
}

/// <summary>
/// Names to check. <see cref="SamAccountName"/> also clashes with another account's implicit sign-in name (its UPN at a
/// suffix the directory knows as its own), and a <see cref="UserPrincipalName"/> at such a suffix with another account's
/// sAMAccountName before the @. <see cref="Mail"/> is compared with mail and proxyAddresses.
/// </summary>
/// <param name="Parent">The container's DN, for <paramref name="Name"/>: Active Directory keeps names unique among siblings whatever the
/// naming attribute, so an OU and a group called Sales can't share a container.</param>
/// <param name="SignsIn">Whether the new object is an account people sign in with (a user), which brings in the implicit UPN rules.</param>
public sealed record AdminNameQuery(string? Parent, string? Name, string? SamAccountName, string? UserPrincipalName, string? Mail, bool SignsIn);

/// <summary>A new object as one LDAP add. Values are text, as LDAP sends them.</summary>
public sealed record AdminNewEntry(string DistinguishedName, string ObjectClass, IReadOnlyList<KeyValuePair<string, IReadOnlyList<string>>> Attributes)
{
    public override string ToString() =>
        $"{nameof(AdminNewEntry)} {{ {DistinguishedName}, {ObjectClass}, attributes: {string.Join(", ", Attributes.Select(attribute => attribute.Key))} }}";
}

public enum AdminAddOutcome
{
    Created,

    /// <summary>An object with that name (or sAMAccountName or UPN) already exists.</summary>
    AlreadyExists,
    AccessDenied,

    /// <summary>The container is gone.</summary>
    ParentNotFound,

    /// <summary>Active Directory refused a value or the object as a whole (a schema or naming rule).</summary>
    ValueRejected,
    Failed,
}

/// <param name="Id">The new object's objectGUID, when it was created and could be read back.</param>
public sealed record AdminAddResult(AdminAddOutcome Outcome, Guid? Id = null);
