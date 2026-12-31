using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.PasswordPolicies;

namespace Ship.Ldap.Directory;

// Fine-grained password policies. The console reads and changes them as the admin through S4U, which direct LDAP can't do,
// so the Password policies page isn't offered in this mode (the core refuses it before asking here). A signed-in user's own
// resultant policy, for their change-password checklist, is read with the service account on Active Directory and Samba
// (msDS-ResultantPSO, then the policy); when the service account can't read it, the checklist shows the domain's rules.
// OpenLDAP has no such policies.
internal sealed partial class LdapDirectory : IPasswordPolicyDirectory
{
    public Task<AdminEntry?> ReadContainerAsync(DirectoryAccount admin, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<AdminEntry?> ReadDomainPolicyAsync(IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        !_ad
            ? Task.FromResult<AdminEntry?>(null)
            : AsServiceAccount(async session =>
            {
                var domain = await ReadAsync(session, BaseDn, "(objectClass=*)", [.. attributes], cancellationToken);
                return domain is null ? null : new AdminEntry(
                    domain.DistinguishedName, domain.AttributeNames.Select(name => new KeyValuePair<string, AdminEntryValues>(name, new AdminEntryValues(domain.Bytes(name)))));
            }, cancellationToken);

    public Task<ResultantPolicyRead> ReadResultantPolicyAsync(DirectoryAccount account, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        !_ad
            ? Task.FromResult(ResultantPolicyRead.None)
            : AsServiceAccount(async session =>
            {
                // msDS-ResultantPSO is constructed, so Active Directory only returns it when the entry itself is read.
                if (await FindUserBySidAsync(session, account.Sid, ["objectSid"], cancellationToken) is not { } user ||
                    await ReadAsync(session, user.DistinguishedName, "(objectClass=*)", [PasswordSettingsText.Resultant], cancellationToken) is not { } own ||
                    own.Text(PasswordSettingsText.Resultant) is not { Length: > 0 } dn)
                {
                    return ResultantPolicyRead.None;
                }

                var policy = await ReadAsync(session, dn, $"(objectClass={PasswordSettingsText.ObjectClass})", [.. attributes], cancellationToken);
                return new ResultantPolicyRead(true, policy is null ? null : new AdminEntry(
                    policy.DistinguishedName, policy.AttributeNames.Select(name => new KeyValuePair<string, AdminEntryValues>(name, new AdminEntryValues(policy.Bytes(name))))));
            }, cancellationToken);
}
