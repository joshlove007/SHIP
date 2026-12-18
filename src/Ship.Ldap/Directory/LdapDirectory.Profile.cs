using System.Globalization;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Profile;
using Ship.Channel;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// Your own profile. Reads use the service account, so they show what it can read rather than what the user could. Writes
// "as the user" can't happen without a broker: they are refused, and Ship.Broker.Core's ProfileWriter then writes only
// what Profile:BrokerWritableAttributes allows, with the service account's rights, on the user's own entry.
internal sealed partial class LdapDirectory : IProfileDirectory
{
    private static readonly string[] ProfileFields =
    [
        "givenName", "sn", "initials", "mail", "otherMailbox", "mobile", "title", "department", "company", "jpegPhoto", "thumbnailPhoto",
    ];

    public Task<UserProfile> ReadProfileAsUserAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            string[] extra = _ad
                ? ["memberOf", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed"]
                : ["pwdChangedTime", "pwdReset"];
            var entry = await ReadAsync(session, account.DistinguishedName, UsersFilter, [.. AccountAttributes, .. MapAll(ProfileFields), .. extra], cancellationToken)
                ?? throw new InvalidOperationException("The signed-in user's entry can't be read.");
            var groups = _ad
                ? [.. entry.Texts("memberOf").Select(DistinguishedNames.FirstValue)]
                : (await DirectGroupsAsync(session, entry, cancellationToken)).Select(group => group.Name);
            var state = await PasswordStateAsync(session, entry, cancellationToken);
            var photo = entry.FirstBytes("jpegPhoto") ?? entry.FirstBytes("thumbnailPhoto");
            var summary = ToAccount(entry);
            return new UserProfile(
                summary.ToSummary(),
                entry.DistinguishedName,
                Text(entry, "givenName"),
                Text(entry, "sn"),
                Text(entry, "initials"),
                Text(entry, "mail"),
                Text(entry, "otherMailbox"),
                Text(entry, "mobile"),
                Text(entry, "title"),
                Text(entry, "department"),
                Text(entry, "company"),
                [.. groups.Order(StringComparer.OrdinalIgnoreCase)],
                state.LastSet,
                state.Expires,
                state.NeverExpires,
                state.MustChange,
                photo is null ? null : PhotoData.ToDataUrl(photo));
        }, cancellationToken);

    public async Task<DirectoryWriteOutcome> WriteOwnAttributesAsync(
        DirectoryAccount account, IReadOnlyList<AttributeChange> changes, WriteAs writeAs, CancellationToken cancellationToken)
    {
        if (writeAs == WriteAs.User || IsServiceAccount(account))
        {
            // No way to act as the user here; only the broker-writable allow-list may be written, with the service account.
            return DirectoryWriteOutcome.InsufficientRights;
        }

        var modifications = new List<LdapModification>();
        foreach (var change in changes)
        {
            if (Map(change.Attribute) is not { } attribute)
            {
                LogWriteRefused(_logger, account.SamAccountName, "no attribute", $"{change.Attribute} has no counterpart in this directory");
                return DirectoryWriteOutcome.Refused;
            }

            modifications.Add(change.Binary is { } binary
                ? LdapModification.Replace(attribute, binary)
                : change.Text is { } text ? LdapModification.Replace(attribute, text) : LdapModification.Replace(attribute, (byte[]?)null));
        }

        try
        {
            await AsServiceAccount(session => session.ModifyAsync(account.DistinguishedName, modifications, null, cancellationToken), cancellationToken);
            return DirectoryWriteOutcome.Written;
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.InsufficientAccessRights)
        {
            return DirectoryWriteOutcome.InsufficientRights;
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.ConstraintViolation or LdapResultCodes.InvalidAttributeSyntax or
            LdapResultCodes.AdminLimitExceeded or LdapResultCodes.UnwillingToPerform or LdapResultCodes.UndefinedAttributeType or LdapResultCodes.ObjectClassViolation)
        {
            LogWriteRefused(_logger, account.SamAccountName, ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
            return DirectoryWriteOutcome.Refused;
        }
    }

    /// <summary>
    /// What an entry says about its password. Active Directory: pwdLastSet = 0 means "must change" unless the password never
    /// expires, which wins. OpenLDAP: ppolicy's pwdChangedTime and pwdReset, with the expiry from the policy entry.
    /// </summary>
    private async Task<(DateTimeOffset? LastSet, DateTimeOffset? Expires, bool NeverExpires, bool MustChange)> PasswordStateAsync(
        ILdapSession session, LdapEntry entry, CancellationToken cancellationToken)
    {
        if (_ad)
        {
            // A userAccountControl that can't be read is taken as no flags: the stricter reading (the password can expire,
            // and pwdLastSet = 0 means it must be changed).
            var flags = UserAccountControl(entry) ?? 0;
            var neverExpiresFlag = (flags & DontExpirePassword) != 0;
            var mustChange = PasswordFlags.MustChange(entry.Text("pwdLastSet"), flags);
            var neverExpires = !mustChange && (neverExpiresFlag ||
                entry.Text("msDS-UserPasswordExpiryTimeComputed") == long.MaxValue.ToString(CultureInfo.InvariantCulture));
            return (FileTime(entry.Text("pwdLastSet")), neverExpires ? null : FileTime(entry.Text("msDS-UserPasswordExpiryTimeComputed")), neverExpires, mustChange);
        }

        var changed = GeneralizedTime(entry.Text("pwdChangedTime"));
        var policy = await ReadPasswordPolicyAsync(session, cancellationToken);
        var reset = string.Equals(entry.Text("pwdReset"), "TRUE", StringComparison.OrdinalIgnoreCase);
        return (changed, policy.MaximumAge is { } age && changed is { } at ? at + age : null, policy.MaximumAge is null && !reset, reset);
    }

    [LoggerMessage(EventId = 5006, Level = LogLevel.Warning, Message = "The directory refused a profile change for {Account}: {Result} ({Reason}).")]
    private static partial void LogWriteRefused(ILogger logger, string account, string result, string reason);
}
