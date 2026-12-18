using System.DirectoryServices.Protocols;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Questions;

namespace Ship.Broker;

// Security answers kept in an attribute on the user (pwmResponseSet by default). Reads run as the broker: recovery is
// anonymous, and the attribute should be confidential, so users usually can't read even their own. Writes run as the
// user (or, for clearing, the admin) first; the decision to retry with the broker's rights is made in Ship.Broker.Core
// (DirectoryResponseStore) and only ever for this one attribute on the user's own entry.
internal sealed partial class ActiveDirectory : IQuestionsDirectory
{
    public Task<IReadOnlyList<string>> ReadResponsesAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(account.DistinguishedName, "(objectClass=user)", SearchScope.Base, attribute));
                if (response.Entries.Count != 1 || !response.Entries[0].Attributes.Contains(attribute))
                {
                    return (IReadOnlyList<string>)[];
                }

                // pwmResponseSet is an octet string holding UTF-8 text; LDAP sends any string attribute as UTF-8 too.
                return [.. response.Entries[0].Attributes[attribute].GetValues(typeof(byte[])).Cast<byte[]>().Select(Encoding.UTF8.GetString)];
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return [];
            }
        }), cancellationToken);

    public Task<DirectoryWriteOutcome> WriteResponsesAsync(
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
                LogResponsesRefused(_logger, account.SamAccountName, attribute, ex.Response.ResultCode.ToString(), ex.Response.ErrorMessage ?? ex.Message);
                return DirectoryWriteOutcome.Refused;
            }
        }, cancellationToken);

    [LoggerMessage(EventId = 6113, Level = LogLevel.Warning, Message = "Active Directory refused writing the security answers ({Attribute}) for {Account}: {Result} ({Reason}).")]
    private static partial void LogResponsesRefused(ILogger logger, string account, string attribute, string result, string reason);
}
