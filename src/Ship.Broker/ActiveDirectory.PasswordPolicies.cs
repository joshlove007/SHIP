using System.DirectoryServices.Protocols;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.PasswordPolicies;

namespace Ship.Broker;

// Fine-grained password policies. The console reads and changes PSOs as the admin (S4U) through the shared admin object
// calls; this file adds the Password Settings Container, read as the admin, and a user's own resultant policy, read with
// the broker's rights for that user's change-password checklist (people can't read password policies themselves). What may
// be written is decided in Ship.Broker.Core (PasswordSettingsObjects).
internal sealed partial class ActiveDirectory : IPasswordPolicyDirectory
{
    public Task<AdminEntry?> ReadContainerAsync(DirectoryAccount admin, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
        {
            var request = new SearchRequest($"{PasswordSettingsObjects.ContainerRdn},{_baseDn.Value}", "(objectClass=*)", SearchScope.Base, Requested(attributes));
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            try
            {
                var response = (SearchResponse)connection.SendRequest(request);
                return response.Entries.Count == 1 ? ToAdminEntry(connection, response.Entries[0], AdminObjects.MaxValues, followRanges: false) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral)
            {
                return null;
            }
        }), cancellationToken);

    public Task<AdminEntry?> ReadDomainPolicyAsync(IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, "(objectClass=*)", SearchScope.Base, Requested(attributes)));
            return response.Entries.Count == 1 ? ToAdminEntry(connection, response.Entries[0], AdminObjects.MaxValues, followRanges: false) : null;
        }), cancellationToken);

    public Task<ResultantPolicyRead> ReadResultantPolicyAsync(DirectoryAccount account, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        Task.Run(() => NormalizeSid(account.Sid) is { } sid
            ? AsBroker(connection =>
            {
                if (FindUserBySid(connection, sid, [PasswordSettingsText.Resultant]) is not { } user || Text(user, PasswordSettingsText.Resultant) is not { } dn)
                {
                    return ResultantPolicyRead.None;
                }

                try
                {
                    var response = (SearchResponse)connection.SendRequest(new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, Requested(attributes)));
                    return new ResultantPolicyRead(true, response.Entries.Count == 1 ? ToAdminEntry(connection, response.Entries[0], AdminObjects.MaxValues, followRanges: false) : null);
                }
                catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral)
                {
                    return new ResultantPolicyRead(true, null);
                }
            })
            : ResultantPolicyRead.None, cancellationToken);
}
