using System.DirectoryServices.Protocols;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Profile;

namespace Ship.Broker;

// Authenticators kept in an attribute on the user (pwmOtpSecret by default). Reads run as the broker: sign-in and recovery
// need them before anyone has a session, and the attribute should be confidential. Writes run as the user (or, for a reset,
// the admin) first; the decision to retry with the broker's rights is made in Ship.Broker.Core (DirectoryAuthenticatorStore),
// only when the policy allows it, and only ever for this one attribute on the user's own entry.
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
}
