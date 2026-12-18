using System.DirectoryServices.Protocols;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Profile;

namespace Ship.Broker;

// Authenticators kept in an attribute on the user (pwmOtpSecret by default). Reads run as the broker: sign-in and recovery
// need them before anyone has a session, and the attribute should be confidential. A user's own authenticator is written
// with the broker's rights, after Ship.Broker.Core checked them, because users must not be able to write this attribute
// themselves (DirectoryAuthenticatorStore); an admin's reset runs as the admin. CanWriteOwnAuthenticatorAsync lets sign-in
// refuse accounts that could change their second factor over LDAP with just their password.
internal sealed partial class ActiveDirectory : IAuthenticatorDirectory
{
    public Task<IReadOnlyList<string>> ReadAuthenticatorAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(account.DistinguishedName, "(objectClass=user)", SearchScope.Base, attribute));
                if (response.Entries.Count != 1 || !response.Entries[0].Attributes.Contains(attribute))
                {
                    return (IReadOnlyList<string>)[];
                }

                // pwmOtpSecret is an octet string holding UTF-8 text; LDAP sends any string attribute as UTF-8 too.
                return [.. response.Entries[0].Attributes[attribute].GetValues(typeof(byte[])).Cast<byte[]>().Select(Encoding.UTF8.GetString)];
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return [];
            }
        }), cancellationToken);

    public Task<DirectoryWriteOutcome> WriteAuthenticatorAsync(
        DirectoryAccount account, string attribute, string? value, DirectoryAccount actingAs, WriteAs writeAs, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var request = new ModifyRequest(account.DistinguishedName, Replace(attribute, value is null ? null : Encoding.UTF8.GetBytes(value)));
            try
            {
                if (writeAs == WriteAs.User)
                {
                    AsUser(actingAs, connection => connection.SendRequest(request));
                }
                else
                {
                    AsBroker(connection => connection.SendRequest(request));
                }

                return DirectoryWriteOutcome.Written;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.InsufficientAccessRights)
            {
                return DirectoryWriteOutcome.InsufficientRights;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.ConstraintViolation or ResultCode.UndefinedAttributeType or
                ResultCode.ObjectClassViolation or ResultCode.UnwillingToPerform or ResultCode.InvalidAttributeSyntax)
            {
                LogAuthenticatorRefused(_logger, account.SamAccountName, attribute, ex.Response.ResultCode.ToString(), ex.Response.ErrorMessage ?? ex.Message);
                return DirectoryWriteOutcome.Refused;
            }
        }, cancellationToken);

    [LoggerMessage(EventId = 1213, Level = LogLevel.Warning, Message = "Active Directory refused writing the authenticator ({Attribute}) for {Account}: {Result} ({Reason}).")]
    private static partial void LogAuthenticatorRefused(ILogger logger, string account, string attribute, string result, string reason);

    public Task<bool> CanWriteOwnAuthenticatorAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(account, connection =>
        {
            // allowedAttributesEffective is computed for whoever asks, so this is what the account itself may write.
            const string effective = "allowedAttributesEffective";
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(account.DistinguishedName, "(objectClass=user)", SearchScope.Base, effective));
            return response.Entries.Count == 1 && response.Entries[0].Attributes.Contains(effective) &&
                response.Entries[0].Attributes[effective].GetValues(typeof(string)).Cast<string>().Any(name => string.Equals(name, attribute, StringComparison.OrdinalIgnoreCase));
        }), cancellationToken);
}
