using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Cryptography;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Registration;
using Ship.Core.Naming;

namespace Ship.Broker;

// Self-registration. Registrants have no account yet, so these calls run as the broker, and the broker only ever creates
// plain users in the OU from policy.json (the decisions are in RegistrationCreateOperation).
internal sealed partial class ActiveDirectory : IRegistrationDirectory
{
    // Windows error codes inside LDAP error messages.
    private const string ErrorPasswordRestriction = "0000052D";
    private const string ErrorUpnNotUnique = "000021C8";

    public Task<bool> IsNameTakenAsync(GeneratedAccountNames names, string container, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var sam = LdapFilter.Escape(names.SamAccountName);
            var upn = LdapFilter.Escape(names.UserPrincipalName);
            var mail = LdapFilter.Escape(names.Mail);
            // Any kind of object (user, group, computer, contact) can hold these names. Every account also answers to
            // sam@<any suffix the directory knows as its own> at sign-in (the implicit UPN at the AD DNS domain, and the
            // other suffixes lookups drop), so the new sAMAccountName must not equal another account's UPN at one of them,
            // and a new UPN at one of them must not have another account's sAMAccountName before the @.
            var suffixes = UpnSuffixes(connection);
            var terms = $"(sAMAccountName={sam})(userPrincipalName={upn})(mail={mail})(proxyAddresses=smtp:{mail})" +
                        string.Concat(suffixes.Select(suffix => $"(userPrincipalName={sam}@{LdapFilter.Escape(suffix)})"));
            var at = names.UserPrincipalName.LastIndexOf('@');
            if (at > 0 && suffixes.Contains(names.UserPrincipalName[(at + 1)..], StringComparer.OrdinalIgnoreCase))
            {
                terms += $"(sAMAccountName={LdapFilter.Escape(names.UserPrincipalName[..at])})";
            }

            var filter = $"(|{terms})";
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, filter, SearchScope.Subtree, "objectGUID"));
            if (response.Entries.Count > 0)
            {
                return true;
            }

            try
            {
                var dn = $"CN={RelativeDistinguishedName.EscapeValue(names.CommonName)},{container}";
                connection.SendRequest(new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, "objectGUID"));
                return true;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return false;
            }
        }), cancellationToken);

    public Task<bool> CreateDisabledUserAsync(NewDirectoryUser user, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var request = new AddRequest(user.DistinguishedName, "user");
            void Set(string name, string? value)
            {
                if (!string.IsNullOrEmpty(value))
                {
                    request.Attributes.Add(new DirectoryAttribute(name, value));
                }
            }

            Set("sAMAccountName", user.Names.SamAccountName);
            Set("userPrincipalName", user.Names.UserPrincipalName);
            Set("mail", user.Names.Mail);
            Set("displayName", user.Names.DisplayName);
            Set("givenName", user.GivenName);
            Set("initials", user.Initials);
            Set("sn", user.Surname);
            Set("otherMailbox", user.RecoveryEmail);
            Set("mobile", user.MobilePhone);
            Set("streetAddress", user.StreetAddress);
            Set("l", user.City);
            Set("st", user.State);
            Set("postalCode", user.PostalCode);
            Set("c", user.Country.Code);
            Set("co", user.Country.Name);
            Set("countryCode", user.Country.NumericCode.ToString(CultureInfo.InvariantCulture));
            Set("description", user.Description);
            Set("adminDescription", user.Marker);
            // Disabled until it has a password (and, with approval on, until an administrator enables it).
            Set("userAccountControl", (NormalAccount | AccountDisabled).ToString(CultureInfo.InvariantCulture));

            return AsBroker(connection =>
            {
                try
                {
                    connection.SendRequest(request);
                    return true;
                }
                catch (DirectoryOperationException ex) when (
                    ex.Response?.ResultCode == ResultCode.EntryAlreadyExists ||
                    (ex.Response?.ResultCode == ResultCode.ConstraintViolation && ex.Response.ErrorMessage?.Contains(ErrorUpnNotUnique, StringComparison.OrdinalIgnoreCase) == true))
                {
                    return false;
                }
            });
        }, cancellationToken);

    public Task<InitialPasswordOutcome> SetInitialPasswordAsync(string distinguishedName, string password, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var value = UnicodePwd(password);
            try
            {
                return AsBroker(connection =>
                {
                    try
                    {
                        connection.SendRequest(new ModifyRequest(distinguishedName, DirectoryAttributeOperation.Replace, "unicodePwd", value));
                        return InitialPasswordOutcome.Set;
                    }
                    catch (DirectoryOperationException ex) when (
                        ex.Response?.ResultCode is ResultCode.UnwillingToPerform or ResultCode.ConstraintViolation &&
                        ex.Response.ErrorMessage?.Contains(ErrorPasswordRestriction, StringComparison.OrdinalIgnoreCase) == true)
                    {
                        return InitialPasswordOutcome.Rejected;
                    }
                });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }, cancellationToken);

    public Task EnableAsync(string distinguishedName, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection => connection.SendRequest(new ModifyRequest(
            distinguishedName, DirectoryAttributeOperation.Replace, "userAccountControl", NormalAccount.ToString(CultureInfo.InvariantCulture)))), cancellationToken);

    public Task ReplacePendingMarkAsync(string distinguishedName, string? replacement, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            // Deleting the exact value first makes the change fail when someone else has decided meanwhile.
            var request = new ModifyRequest(distinguishedName,
                DirectoryAttributeOperation.Delete, "description", RegistrationPolicy.PendingApprovalDescription);
            if (replacement is not null)
            {
                var add = new DirectoryAttributeModification { Name = "description", Operation = DirectoryAttributeOperation.Add };
                add.Add(replacement);
                request.Modifications.Add(add);
            }

            return connection.SendRequest(request);
        }), cancellationToken);

    public Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection => connection.SendRequest(new DeleteRequest(distinguishedName))), cancellationToken);

    public Task<bool> DeleteIfCreatedAsync(NewDirectoryUser user, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            try
            {
                var filter = $"(&(objectCategory=person)(objectClass=user)(adminDescription={LdapFilter.Escape(user.Marker)}))";
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(user.DistinguishedName, filter, SearchScope.Base, "objectGUID"));
                if (response.Entries.Count == 0)
                {
                    return false;
                }
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return false;
            }

            connection.SendRequest(new DeleteRequest(user.DistinguishedName));
            return true;
        }), cancellationToken);
}
