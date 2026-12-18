using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Recovery;

namespace Ship.Broker;

// Forgotten passwords. These run with the broker's own rights (not as the user, who can't prove who they are yet), so
// RecoveryEligibility in Ship.Broker.Core decides first which accounts may be touched; this file only reads and writes.
internal sealed partial class ActiveDirectory : IRecoveryDirectory
{
    // LDAP_SERVER_POLICY_HINTS: makes a reset honour password history too, like a change does (Windows Server 2012 and later).
    private const string PolicyHintsOid = "1.2.840.113556.1.4.2239";
    private static readonly byte[] PolicyHintsOn = [0x30, 0x03, 0x02, 0x01, 0x01];

    private static readonly string[] RecoveryAttributes = [.. AccountAttributes, "otherMailbox", "adminCount"];

    public Task<RecoveryAccount?> FindRecoveryAccountAsync(string login, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            using var connection = Open();
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, LoginFilter(login), SearchScope.Subtree, RecoveryAttributes));
            return response.Entries.Count == 1 ? ToRecoveryAccount(connection, response.Entries[0]) : null;
        }, cancellationToken);

    public Task<RecoveryAccount?> FindRecoveryAccountBySidAsync(string sid, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            try
            {
                sid = new SecurityIdentifier(sid).Value;
            }
            catch (ArgumentException)
            {
                return null;
            }

            using var connection = Open();
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                    $"<SID={sid}>", "(&(objectCategory=person)(objectClass=user))", SearchScope.Base, RecoveryAttributes));
                return response.Entries.Count == 1 ? ToRecoveryAccount(connection, response.Entries[0]) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return null;
            }
        }, cancellationToken);

    public Task<PasswordResetOutcome> ResetPasswordAsync(DirectoryAccount account, string newPassword, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            // unicodePwd takes the password in quotes, as UTF-16LE, and only over an encrypted connection (Open() seals it).
            var value = Encoding.Unicode.GetBytes($"\"{newPassword}\"");
            try
            {
                using var connection = Open();
                var request = new ModifyRequest(account.DistinguishedName, DirectoryAttributeOperation.Replace, "unicodePwd", value);
                request.Controls.Add(new DirectoryControl(PolicyHintsOid, PolicyHintsOn, isCritical: false, serverSide: true));
                connection.SendRequest(request);
                return PasswordResetOutcome.Reset;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.ConstraintViolation or ResultCode.UnwillingToPerform)
            {
                // 0000052D is the domain's password policy (length, complexity, history). The server's message never contains the password.
                LogResetRejected(_logger, account.SamAccountName, ex.Response.ResultCode.ToString(), ex.Response.ErrorMessage ?? ex.Message);
                return PasswordResetOutcome.Rejected;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }, cancellationToken);

    public Task UnlockAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            using var connection = Open();
            connection.SendRequest(new ModifyRequest(account.DistinguishedName, DirectoryAttributeOperation.Replace, "lockoutTime", "0"));
        }, cancellationToken);

    private RecoveryAccount ToRecoveryAccount(LdapConnection connection, SearchResultEntry entry)
    {
        var account = ToAccount(entry);
        // tokenGroups is computed by the DC (every group, nested ones and the primary group included) and can only be
        // read with a base search on the user. Without it the account counts as protected.
        var groups = (SearchResponse)connection.SendRequest(new SearchRequest(entry.DistinguishedName, "(objectClass=*)", SearchScope.Base, "tokenGroups"));
        var groupSids = groups.Entries.Count == 1 && groups.Entries[0].Attributes.Contains("tokenGroups")
            ? groups.Entries[0].Attributes["tokenGroups"].GetValues(typeof(byte[])).Cast<byte[]>().Select(bytes => new SecurityIdentifier(bytes, 0).Value).ToList()
            : null;
        return new RecoveryAccount(
            account,
            Texts(entry, "otherMailbox").FirstOrDefault(address => address.Contains('@', StringComparison.Ordinal))?.Trim(),
            int.TryParse(Text(entry, "adminCount"), CultureInfo.InvariantCulture, out var adminCount) ? adminCount : 0,
            groupSids);
    }

    [LoggerMessage(EventId = 6011, Level = LogLevel.Warning, Message = "The domain refused the new password for {Account}: {Result} ({Reason}).")]
    private static partial void LogResetRejected(ILogger logger, string account, string result, string reason);
}
