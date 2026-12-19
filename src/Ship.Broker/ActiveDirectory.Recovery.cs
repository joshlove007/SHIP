using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Recovery;

namespace Ship.Broker;

// Forgotten passwords. These run as the broker (the user can't prove who they are yet), so RecoveryEligibility in
// Ship.Broker.Core decides first which accounts may be touched; this file only reads and writes.
internal sealed partial class ActiveDirectory : IRecoveryDirectory
{
    // LDAP_SERVER_POLICY_HINTS: makes a reset honour password history too, like a change does (Windows Server 2012 and later).
    private const string PolicyHintsOid = "1.2.840.113556.1.4.2239";
    private static readonly byte[] PolicyHintsOn = [0x30, 0x03, 0x02, 0x01, 0x01];

    // Built on first use: static initializers in different partial files run in no guaranteed order.
    private static string[] RecoveryAttributes => field ??= [.. AccountAttributes, "otherMailbox", "adminCount"];

    public Task<IReadOnlyList<string>> GetUpnSuffixesAsync(CancellationToken cancellationToken) =>
        Task.Run(() => (IReadOnlyList<string>)UpnSuffixes(connection: null), cancellationToken);

    public Task<RecoveryAccount?> FindRecoveryAccountAsync(string login, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
            FindUserByLogin(connection, login, RecoveryAttributes) is { } entry ? ToRecoveryAccount(connection, entry) : null), cancellationToken);

    public Task<RecoveryAccount?> FindRecoveryAccountBySidAsync(string sid, CancellationToken cancellationToken) =>
        Task.Run(() => NormalizeSid(sid) is { } normalized
            ? AsBroker(connection => FindUserBySid(connection, normalized, RecoveryAttributes) is { } entry ? ToRecoveryAccount(connection, entry) : null)
            : null, cancellationToken);

    // The address comes from an anonymous form, so it's escaped and the search is bounded; RecoveryUsernameOperation decides who gets a reminder.
    public Task<RecoveryEmailMatches> FindRecoveryAccountsByEmailAsync(string address, int limit, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var request = new SearchRequest(
                _baseDn.Value, $"(&(objectCategory=person)(objectClass=user)(otherMailbox={LdapFilter.Escape(address)}))", SearchScope.Subtree, RecoveryAttributes)
            {
                SizeLimit = limit + 1,
            };
            SearchResponse response;
            try
            {
                response = (SearchResponse)connection.SendRequest(request);
            }
            catch (DirectoryOperationException ex) when (ex.Response is SearchResponse { ResultCode: ResultCode.SizeLimitExceeded })
            {
                return new RecoveryEmailMatches([], Truncated: true);
            }

            // A list cut short is refused whatever it holds, so its accounts' groups aren't read (anonymous requests ask for this).
            var entries = response.Entries.Cast<SearchResultEntry>().ToList();
            return entries.Count > limit
                ? new RecoveryEmailMatches([], Truncated: true)
                : new RecoveryEmailMatches([.. entries.Select(entry => ToRecoveryAccount(connection, entry))], Truncated: false);
        }), cancellationToken);

    public Task<PasswordResetOutcome> ResetPasswordAsync(DirectoryAccount account, string newPassword, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var value = UnicodePwd(newPassword);
            try
            {
                return AsBroker(connection =>
                {
                    var request = new ModifyRequest(account.DistinguishedName, DirectoryAttributeOperation.Replace, "unicodePwd", value);
                    request.Controls.Add(new DirectoryControl(PolicyHintsOid, PolicyHintsOn, isCritical: false, serverSide: true));
                    connection.SendRequest(request);
                    return PasswordResetOutcome.Reset;
                });
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.ConstraintViolation or ResultCode.UnwillingToPerform)
            {
                // 0000052D is the domain's password policy (length, complexity, history). The server's message never contains the password.
                LogResetRefused(_logger, account.SamAccountName, ex.Response.ResultCode.ToString(), ex.Response.ErrorMessage ?? ex.Message);
                return PasswordResetOutcome.Rejected;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }, cancellationToken);

    public Task UnlockAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
            connection.SendRequest(new ModifyRequest(account.DistinguishedName, DirectoryAttributeOperation.Replace, "lockoutTime", "0"))), cancellationToken);

    // Group names come from a recovery profile in the broker policy, never from the portal.
    public Task<string?> FindGroupSidAsync(string group, CancellationToken cancellationToken) =>
        Task.Run(() => FindGroupSid(group)?.Value, cancellationToken);

    private RecoveryAccount ToRecoveryAccount(LdapConnection connection, SearchResultEntry entry)
    {
        var account = ToAccount(entry);
        // tokenGroups is computed by the DC (every group, nested ones and the primary group included) and can only be
        // read with a base search on the user. Without it the account counts as protected.
        // A failed read is treated the same way, so it follows the normal refusal path instead of surfacing as an error
        // that only existing accounts could trigger.
        List<string>? groupSids = null;
        try
        {
            var groups = (SearchResponse)connection.SendRequest(new SearchRequest(entry.DistinguishedName, "(objectClass=*)", SearchScope.Base, "tokenGroups"));
            groupSids = groups.Entries.Count == 1 && groups.Entries[0].Attributes.Contains("tokenGroups")
                ? groups.Entries[0].Attributes["tokenGroups"].GetValues(typeof(byte[])).Cast<byte[]>().Select(bytes => new SecurityIdentifier(bytes, 0).Value).ToList()
                : null;
        }
        catch (Exception ex) when (ex is DirectoryOperationException or LdapException)
        {
            groupSids = null;
        }
        return new RecoveryAccount(
            account,
            Texts(entry, "otherMailbox").FirstOrDefault(address => address.Contains('@', StringComparison.Ordinal))?.Trim(),
            Ship.Broker.Core.DirectoryText.AccountAttributeText.AdminCount(Text(entry, "adminCount")),
            groupSids);
    }

    [LoggerMessage(EventId = 6011, Level = LogLevel.Warning, Message = "Active Directory refused the new password for {Account}: {Result} ({Reason}).")]
    private static partial void LogResetRefused(ILogger logger, string account, string result, string reason);
}
