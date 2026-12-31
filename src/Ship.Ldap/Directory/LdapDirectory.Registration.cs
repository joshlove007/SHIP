using System.Globalization;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Registration;
using Ship.Core.Naming;
using Ship.Ldap.Client;
using Ship.Ldap.Filters;

namespace Ship.Ldap.Directory;

// Self-registration, with the service account's rights (registrants have no account yet). Ship.Broker.Core only ever
// creates plain users in the OU from the policy. OpenLDAP accounts are inetOrgPerson entries, created locked with ppolicy's
// permanent lock (so ppolicy has to be loaded) and unlocked once they have a password; the attempt's marker goes in
// description, as OpenLDAP has no adminDescription.
internal sealed partial class LdapDirectory : IRegistrationDirectory
{
    private const string ErrorUpnNotUnique = "000021C8";

    public Task<bool> IsNameTakenAsync(GeneratedAccountNames names, string container, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var sam = LdapFilter.Escape(names.SamAccountName);
            var upn = LdapFilter.Escape(names.UserPrincipalName);
            var mail = LdapFilter.Escape(names.Mail);
            // Every account also answers to login@<any suffix the directory knows as its own> at sign-in, so the new login name
            // must not equal another account's principal name at one of them, and a new principal name at one of them must
            // not have another account's login name before the @.
            var suffixes = await UpnSuffixesAsync(session, cancellationToken);
            var terms = string.Concat(suffixes.Select(suffix => $"({PrincipalAttribute}={sam}@{LdapFilter.Escape(suffix)})"));
            var at = names.UserPrincipalName.LastIndexOf('@');
            if (at > 0 && suffixes.Contains(names.UserPrincipalName[(at + 1)..], StringComparer.OrdinalIgnoreCase))
            {
                terms += $"({LoginAttribute}={LdapFilter.Escape(names.UserPrincipalName[..at])})";
            }

            var filter = _ad
                ? $"(|(sAMAccountName={sam})(userPrincipalName={upn})(mail={mail})(proxyAddresses=smtp:{mail}){terms})"
                : $"(|(uid={sam})(mail={upn})(mail={mail}){terms})";
            if ((await session.SearchAsync(BaseDn, LdapScope.Subtree, filter, ["cn"], 1, cancellationToken)).Count > 0)
            {
                return true;
            }

            var dn = $"CN={RelativeDistinguishedName.EscapeValue(names.CommonName)},{container}";
            return await ReadAsync(session, dn, "(objectClass=*)", ["cn"], cancellationToken) is not null;
        }, cancellationToken);

    public Task<bool> CreateDisabledUserAsync(NewDirectoryUser user, CancellationToken cancellationToken)
    {
        var attributes = new List<LdapModification>();
        void Set(string name, params string?[] values)
        {
            if (values.Where(value => !string.IsNullOrEmpty(value)).ToArray() is { Length: > 0 } present && Map(name) is { } mapped)
            {
                attributes.Add(LdapModification.Add(mapped, present!));
            }
        }

        if (_ad)
        {
            Set("objectClass", "user");
            Set("sAMAccountName", user.Names.SamAccountName);
            Set("userPrincipalName", user.Names.UserPrincipalName);
            Set("c", user.Country.Code);
            Set("co", user.Country.Name);
            Set("countryCode", user.Country.NumericCode.ToString(CultureInfo.InvariantCulture));
            Set("streetAddress", user.StreetAddress);
            Set("description", user.Description);
            Set("adminDescription", user.Marker);
            // Disabled until it has a password (and, with approval on, until an administrator enables it).
            Set("userAccountControl", (NormalAccount | AccountDisabled).ToString(CultureInfo.InvariantCulture));
        }
        else
        {
            Set("objectClass", "top", "person", "organizationalPerson", "inetOrgPerson");
            Set("cn", user.Names.CommonName);
            Set("uid", user.Names.SamAccountName);
            Set("description", user.Description, user.Marker);
            Set("street", user.StreetAddress);
            Set("pwdAccountLockedTime", OpenLdapFilter.PermanentLock);
        }

        Set("mail", user.Names.Mail);
        Set("displayName", user.Names.DisplayName);
        Set("givenName", user.GivenName);
        Set("initials", user.Initials);
        Set("sn", user.Surname);
        Set("otherMailbox", user.RecoveryEmail);
        Set("mobile", user.MobilePhone);
        Set("l", user.City);
        Set("st", user.State);
        Set("postalCode", user.PostalCode);

        return AsServiceAccount(async session =>
        {
            try
            {
                await session.AddAsync(user.DistinguishedName, attributes, cancellationToken);
                return true;
            }
            catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.EntryAlreadyExists ||
                (ex.ResultCode == LdapResultCodes.ConstraintViolation && ex.Mentions(ErrorUpnNotUnique)))
            {
                return false;
            }
        }, cancellationToken);
    }

    public async Task<InitialPasswordOutcome> SetInitialPasswordAsync(string distinguishedName, string password, CancellationToken cancellationToken)
    {
        try
        {
            await AsServiceAccount(session => SetPasswordAsync(session, distinguishedName, password, hints: null, cancellationToken), cancellationToken);
            return InitialPasswordOutcome.Set;
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.UnwillingToPerform or LdapResultCodes.ConstraintViolation &&
            (!_ad || ex.Mentions(ErrorPasswordRestriction)))
        {
            return InitialPasswordOutcome.Rejected;
        }
    }

    public Task EnableAsync(string distinguishedName, CancellationToken cancellationToken) =>
        AsServiceAccount(session => _ad
            ? session.ModifyAsync(distinguishedName, [LdapModification.Replace("userAccountControl", NormalAccount.ToString(CultureInfo.InvariantCulture))], null, cancellationToken)
            : session.ModifyAsync(distinguishedName, [LdapModification.Delete("pwdAccountLockedTime", OpenLdapFilter.PermanentLock)], null, cancellationToken), cancellationToken);

    public Task ReplacePendingMarkAsync(string distinguishedName, string? replacement, CancellationToken cancellationToken) =>
        AsServiceAccount(session =>
        {
            // Deleting the exact value first makes the change fail when someone else has decided meanwhile.
            List<LdapModification> changes = [LdapModification.Delete("description", RegistrationPolicy.PendingApprovalDescription)];
            if (replacement is not null)
            {
                changes.Add(LdapModification.Add("description", replacement));
            }

            return session.ModifyAsync(distinguishedName, changes, null, cancellationToken);
        }, cancellationToken);

    public Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken) =>
        AsServiceAccount(session => session.DeleteAsync(distinguishedName, cancellationToken), cancellationToken);

    public Task<bool> DeleteIfCreatedAsync(NewDirectoryUser user, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var marker = _ad ? "adminDescription" : "description";
            if (await ReadAsync(session, user.DistinguishedName, $"(&{UsersFilter}({marker}={LdapFilter.Escape(user.Marker)}))", ["cn"], cancellationToken) is null)
            {
                return false;
            }

            await session.DeleteAsync(user.DistinguishedName, cancellationToken);
            return true;
        }, cancellationToken);
}
