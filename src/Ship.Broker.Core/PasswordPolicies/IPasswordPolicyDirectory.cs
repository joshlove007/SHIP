using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// The directory side of fine-grained password policies beyond what the console already shares: PSOs are read and their
/// settings and msDS-PSOAppliesTo changed through <see cref="IAdminObjectDirectory"/>, created through
/// <see cref="AdminCreate.IAdminCreateDirectory"/> and deleted through <see cref="AdminLifecycle.IAdminLifecycleDirectory"/>,
/// all as the admin. Only <see cref="ReadResultantPolicyAsync"/> uses the broker's rights. What may be written, and with
/// which values, is decided in the core.
/// </summary>
public interface IPasswordPolicyDirectory
{
    /// <summary>
    /// The domain's Password Settings Container (<c>CN=Password Settings Container,CN=System,&lt;domain&gt;</c>), read as the
    /// admin with <paramref name="attributes"/>. Null when it doesn't exist or the admin can't read it.
    /// </summary>
    Task<AdminEntry?> ReadContainerAsync(DirectoryAccount admin, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken);

    /// <summary>
    /// The fine-grained password policy that applies to <paramref name="account"/> (its msDS-ResultantPSO), with
    /// <paramref name="attributes"/>. Read with the broker's (or direct LDAP's service account's) rights, because people can't
    /// read password policies themselves; only for the account's own change-password checklist, and for the self-change
    /// guard on an admin's own account (<see cref="PasswordPolicySelfGuard"/>).
    /// </summary>
    Task<ResultantPolicyRead> ReadResultantPolicyAsync(DirectoryAccount account, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken);

    /// <summary>
    /// The domain's own password and lockout settings (the domain object), with <paramref name="attributes"/>, read with the
    /// broker's (or direct LDAP's service account's) rights. Null when they can't be read, or the directory has no such
    /// settings (OpenLDAP). Used where a person's lockout end is worked out for the Dock status read.
    /// </summary>
    Task<AdminEntry?> ReadDomainPolicyAsync(IReadOnlyCollection<string> attributes, CancellationToken cancellationToken);
}

/// <summary>What <see cref="IPasswordPolicyDirectory.ReadResultantPolicyAsync"/> found.</summary>
/// <param name="Applies">The account has a resultant policy (msDS-ResultantPSO is set).</param>
/// <param name="Policy">That policy, or null when it couldn't be read.</param>
public sealed record ResultantPolicyRead(bool Applies, AdminEntry? Policy)
{
    public static ResultantPolicyRead None { get; } = new(false, null);
}
