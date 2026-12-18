using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Questions;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// Security answers in an attribute on the user (pwmResponseSet by default), read and written with the service account.
// A user saving their own answers is refused "as the user", so Ship.Broker.Core's DirectoryResponseStore writes only that
// one attribute on their own entry. An admin clearing someone else's answers is an admin change, so it's limited to
// DirectLdap:AdminOus like the console's other changes.
internal sealed partial class LdapDirectory : IQuestionsDirectory
{
    public Task<IReadOnlyList<string>> ReadResponsesAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        AsServiceAccount<IReadOnlyList<string>>(async session =>
            await ReadAsync(session, account.DistinguishedName, UsersFilter, [attribute], cancellationToken) is { } entry
                ? [.. entry.Bytes(attribute).Select(Encoding.UTF8.GetString)]
                : [], cancellationToken);

    public async Task<DirectoryWriteOutcome> WriteResponsesAsync(
        DirectoryAccount account, string attribute, string? value, DirectoryAccount actingAs, WriteAs writeAs, CancellationToken cancellationToken)
    {
        var own = string.Equals(account.Sid, actingAs.Sid, StringComparison.OrdinalIgnoreCase);
        if (IsServiceAccount(account.DistinguishedName) || (writeAs == WriteAs.User && (own || !MayChange(account.DistinguishedName))))
        {
            if (writeAs == WriteAs.User && !own)
            {
                LogOutsideAdminOus(_logger, actingAs.SamAccountName, "clear security questions", account.SamAccountName);
            }

            return DirectoryWriteOutcome.InsufficientRights;
        }

        try
        {
            await AsServiceAccount(session => session.ModifyAsync(
                account.DistinguishedName, [LdapModification.Replace(attribute, value is null ? null : Encoding.UTF8.GetBytes(value))], null, cancellationToken), cancellationToken);
            return DirectoryWriteOutcome.Written;
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.InsufficientAccessRights)
        {
            return DirectoryWriteOutcome.InsufficientRights;
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.ConstraintViolation or LdapResultCodes.UndefinedAttributeType or
            LdapResultCodes.ObjectClassViolation or LdapResultCodes.UnwillingToPerform or LdapResultCodes.InvalidAttributeSyntax)
        {
            LogResponsesRefused(_logger, account.SamAccountName, attribute, ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
            return DirectoryWriteOutcome.Refused;
        }
    }

    [LoggerMessage(EventId = 6113, Level = LogLevel.Warning, Message = "The directory refused writing the security answers ({Attribute}) for {Account}: {Result} ({Reason}).")]
    private static partial void LogResponsesRefused(ILogger logger, string account, string attribute, string result, string reason);
}
