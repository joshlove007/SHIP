using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Recovery;
using Ship.Ldap.Client;
using Ship.Ldap.Filters;

namespace Ship.Ldap.Directory;

// Forgotten passwords, with the service account's rights (the user can't prove who they are yet), so RecoveryEligibility
// in Ship.Broker.Core decides first which accounts may be touched. Besides adminCount and the built-in admin groups,
// members of DirectLdap:ProtectedGroups and of the admin group count as protected here, since OpenLDAP has neither.
internal sealed partial class LdapDirectory : IRecoveryDirectory
{
    private string[] RecoveryAttributes => [.. AccountAttributes, .. MapAll(["otherMailbox"]), .. _ad ? ["adminCount"] : Array.Empty<string>()];

    public Task<IReadOnlyList<string>> GetUpnSuffixesAsync(CancellationToken cancellationToken) =>
        AsServiceAccount<IReadOnlyList<string>>(async session => await UpnSuffixesAsync(session, cancellationToken), cancellationToken);

    public Task<RecoveryAccount?> FindRecoveryAccountAsync(string login, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
            await FindUserByLoginAsync(session, login, RecoveryAttributes, cancellationToken) is { } entry ? await ToRecoveryAccountAsync(session, entry, cancellationToken) : null, cancellationToken);

    public Task<RecoveryAccount?> FindRecoveryAccountBySidAsync(string sid, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
            await FindUserBySidAsync(session, sid, RecoveryAttributes, cancellationToken) is { } entry ? await ToRecoveryAccountAsync(session, entry, cancellationToken) : null, cancellationToken);

    // The address comes from an anonymous form, so it's escaped and the search is bounded; RecoveryUsernameOperation decides
    // who gets a reminder. Without a recovery email attribute (OpenLDAP with none configured) nobody has one.
    public Task<RecoveryEmailMatches> FindRecoveryAccountsByEmailAsync(string address, int limit, CancellationToken cancellationToken) =>
        Map("otherMailbox") is not { } attribute
            ? Task.FromResult(new RecoveryEmailMatches([], Truncated: false))
            : AsServiceAccount(async session =>
            {
                // One more than asked for, counted before the service account is left out, says whether the list is complete.
                var entries = await session.SearchAsync(
                    BaseDn, LdapScope.Subtree, $"(&{UsersFilter}({attribute}={LdapFilter.Escape(address)}))", RecoveryAttributes, limit + 1, cancellationToken);
                // A list cut short is refused whatever it holds, so its accounts' groups aren't read (anonymous requests ask for this).
                if (entries.Count > limit)
                {
                    return new RecoveryEmailMatches([], Truncated: true);
                }

                var found = new List<RecoveryAccount>();
                foreach (var entry in entries.Where(entry => !IsServiceAccount(entry)))
                {
                    found.Add(await ToRecoveryAccountAsync(session, entry, cancellationToken));
                }

                return new RecoveryEmailMatches(found, Truncated: false);
            }, cancellationToken);

    public async Task<PasswordResetOutcome> ResetPasswordAsync(DirectoryAccount account, string newPassword, CancellationToken cancellationToken)
    {
        if (IsServiceAccount(account))
        {
            throw new InvalidOperationException("The service account is never reset through SHIP.");
        }

        try
        {
            await AsServiceAccount(session => SetPasswordAsync(session, account.DistinguishedName, newPassword, LdapAsn.PolicyHints, cancellationToken), cancellationToken);
            return PasswordResetOutcome.Reset;
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.ConstraintViolation or LdapResultCodes.UnwillingToPerform)
        {
            // 0000052D (Active Directory) or ppolicy's quality, length and history checks. The message never holds the password.
            LogResetRefused(_logger, account.SamAccountName, ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
            return PasswordResetOutcome.Rejected;
        }
    }

    public Task UnlockAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        AsServiceAccount(session => UnlockAsync(session, account.DistinguishedName, cancellationToken), cancellationToken);

    // Group names come from a recovery profile in the policy, never from the portal.
    public Task<string?> FindGroupSidAsync(string group, CancellationToken cancellationToken) =>
        AsServiceAccount(session => GroupSidAsync(session, group, cancellationToken), cancellationToken);

    /// <summary>
    /// Sets a password without the old one: unicodePwd in Active Directory (with <paramref name="hints"/> so history
    /// applies), the Password Modify operation in OpenLDAP (which applies ppolicy).
    /// </summary>
    private async Task SetPasswordAsync(ILdapSession session, string distinguishedName, string password, LdapControl? hints, CancellationToken cancellationToken)
    {
        if (!_ad)
        {
            await session.PasswordModifyAsync(distinguishedName, oldPassword: null, password, cancellationToken);
            return;
        }

        var value = UnicodePwd(password);
        try
        {
            await session.ModifyAsync(distinguishedName, [new LdapModification(LdapModificationKind.Replace, "unicodePwd", [value])], hints, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }

    /// <summary>
    /// Clears a lockout: lockoutTime = 0 in Active Directory; in OpenLDAP, ppolicy's pwdAccountLockedTime, but only a
    /// lockout's value, never the permanent one that means "disabled".
    /// </summary>
    private async Task UnlockAsync(ILdapSession session, string distinguishedName, CancellationToken cancellationToken)
    {
        if (_ad)
        {
            await session.ModifyAsync(distinguishedName, [LdapModification.Replace("lockoutTime", "0")], null, cancellationToken);
            return;
        }

        if (await ReadAsync(session, distinguishedName, "(objectClass=*)", ["pwdAccountLockedTime"], cancellationToken) is not { } entry ||
            entry.Text("pwdAccountLockedTime") is not { } locked || locked == OpenLdapFilter.PermanentLock)
        {
            return;
        }

        try
        {
            // Deleting the exact value read: if it changed meanwhile (for example to disabled), nothing is removed.
            await session.ModifyAsync(distinguishedName, [LdapModification.Delete("pwdAccountLockedTime", locked)], null, cancellationToken);
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.NoSuchAttribute)
        {
        }
    }

    private async Task<RecoveryAccount> ToRecoveryAccountAsync(ILdapSession session, LdapEntry entry, CancellationToken cancellationToken)
    {
        // Every group the account is in, nested ones included. Without them the account counts as protected; a failed
        // read is treated the same way, so it follows the normal refusal path instead of surfacing as an error. Unreadable
        // groups keep the directory's own adminCount: null groups already count as protected, and recovery's callers tell
        // "adminCount says protected" apart from "groups unknown" (a username reminder must not take one for the other).
        var groups = await GroupsOfAsync(session, entry, cancellationToken);
        var adminCount = _ad ? Ship.Broker.Core.DirectoryText.AccountAttributeText.AdminCount(entry.Text("adminCount")) : 0;
        if (adminCount == 0 && groups is not null && await IsProtectedByPolicyAsync(session, groups, cancellationToken))
        {
            adminCount = 1;
        }

        return new RecoveryAccount(
            await ToSignInAccountAsync(session, entry, cancellationToken),
            Texts(entry, "otherMailbox").FirstOrDefault(address => address.Contains('@', StringComparison.Ordinal))?.Trim(),
            adminCount,
            groups is null ? null : [.. groups.Select(group => group.Sid)]);
    }

    [LoggerMessage(EventId = 6011, Level = LogLevel.Warning, Message = "The directory refused the new password for {Account}: {Result} ({Reason}).")]
    private static partial void LogResetRefused(ILogger logger, string account, string result, string reason);
}
