using System.DirectoryServices.Protocols;
using System.Globalization;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Profile;
using Ship.Channel;

namespace Ship.Broker;

// Your own profile. Reads run as the user (S4U), so AD's own permissions decide what they see. Writes run as the user
// too, or as the broker when Ship.Broker.Core's ProfileWriter decided the attribute is on the broker-writable allow-list.
// The object is always the account behind the session.
internal sealed partial class ActiveDirectory : IProfileDirectory
{
    /// <summary>The most groups a profile lists; far more than anyone is in, and a bound on the reads.</summary>
    private const int MaxProfileValues = 10_000;

    // Built on first use: static field initializers in different partial files run in no guaranteed order, so this
    // can't be a field that reads AccountAttributes (declared in ActiveDirectory.cs).
    private static string[] ProfileAttributes => field ??=
    [
        .. AccountAttributes,
        "givenName", "sn", "initials", "mail", "otherMailbox", "mobile", "title", "department", "company", "memberOf",
        "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "jpegPhoto", "thumbnailPhoto",
    ];

    public Task<UserProfile> ReadProfileAsUserAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(account, connection =>
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                account.DistinguishedName, "(objectClass=user)", SearchScope.Base, ProfileAttributes));
            var entry = response.Entries[0];
            return ToProfile(entry, AllTexts(connection, entry, "memberOf"));
        }), cancellationToken);

    /// <summary>
    /// Every value of a multi-valued attribute. For an account in very many groups Active Directory sends <c>memberOf</c> in
    /// ranges (<c>memberOf;range=0-1499</c>, and no plain <c>memberOf</c>); the rest is read range by range, up to
    /// <see cref="MaxProfileValues"/>.
    /// </summary>
    private static List<string> AllTexts(LdapConnection connection, SearchResultEntry entry, string name)
    {
        // AD may send an empty plain attribute next to the ranged one: only values count.
        if (Texts(entry, name) is { Length: > 0 } plain)
        {
            return [.. plain];
        }

        var values = new List<string>();
        var (part, end) = RangedTexts(entry, name);
        values.AddRange(part);
        while (end != "*" && values.Count < MaxProfileValues && int.TryParse(end, CultureInfo.InvariantCulture, out var upper))
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                entry.DistinguishedName, "(objectClass=*)", SearchScope.Base, $"{name};range={((long)upper + 1).ToString(CultureInfo.InvariantCulture)}-*"));
            if (response.Entries.Count != 1)
            {
                break;
            }

            (part, end) = RangedTexts(response.Entries[0], name);
            if (part.Count == 0)
            {
                break;
            }

            values.AddRange(part);
        }

        return [.. values.Take(MaxProfileValues)];
    }

    // The values of name;range=low-high in this entry, and its upper end ("*" for the last range or none at all).
    private static (List<string> Values, string End) RangedTexts(SearchResultEntry entry, string name)
    {
        foreach (string returned in entry.Attributes.AttributeNames)
        {
            var range = returned.IndexOf(";range=", StringComparison.OrdinalIgnoreCase);
            if (range > 0 && string.Equals(returned[..range], name, StringComparison.OrdinalIgnoreCase))
            {
                var end = returned[(range + 7)..].Split('-') is [_, var last] ? last : "*";
                return ([.. entry.Attributes[returned].GetValues(typeof(string)).Cast<string>()], end);
            }
        }

        return ([], "*");
    }

    public Task<DirectoryWriteOutcome> WriteOwnAttributesAsync(
        DirectoryAccount account, IReadOnlyList<AttributeChange> changes, WriteAs writeAs, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var request = new ModifyRequest(account.DistinguishedName, [.. changes.Select(change => Replace(change.Attribute, change.Binary ?? (object?)change.Text))]);
            return writeAs == WriteAs.Broker
                ? AsBroker(connection => Modify(connection, account, request))
                : AsUser(account, connection => Modify(connection, account, request));
        }, cancellationToken);

    private DirectoryWriteOutcome Modify(LdapConnection connection, DirectoryAccount account, ModifyRequest request)
    {
        try
        {
            connection.SendRequest(request);
            return DirectoryWriteOutcome.Written;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.InsufficientAccessRights)
        {
            return DirectoryWriteOutcome.InsufficientRights;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is
            ResultCode.ConstraintViolation or ResultCode.InvalidAttributeSyntax or ResultCode.AdminLimitExceeded or ResultCode.UnwillingToPerform)
        {
            LogWriteRefused(_logger, account.SamAccountName, ex.Response.ResultCode.ToString(), ex.Response.ErrorMessage);
            return DirectoryWriteOutcome.Refused;
        }
    }

    private UserProfile ToProfile(SearchResultEntry entry, IEnumerable<string> memberOf)
    {
        var account = ToAccount(entry);
        var photo = Bytes(entry, "jpegPhoto") ?? Bytes(entry, "thumbnailPhoto");
        var (mustChange, neverExpires) = PasswordState(entry);
        return new UserProfile(
            account.ToSummary(),
            account.DistinguishedName,
            Text(entry, "givenName"),
            Text(entry, "sn"),
            Text(entry, "initials"),
            Text(entry, "mail"),
            Text(entry, "otherMailbox"),
            Text(entry, "mobile"),
            Text(entry, "title"),
            Text(entry, "department"),
            Text(entry, "company"),
            [.. memberOf.Select(DistinguishedNames.FirstValue).Order(StringComparer.OrdinalIgnoreCase)],
            FileTime(Text(entry, "pwdLastSet")),
            FileTime(Text(entry, "msDS-UserPasswordExpiryTimeComputed")),
            neverExpires,
            mustChange,
            photo is null ? null : PhotoData.ToDataUrl(photo));
    }

    [LoggerMessage(EventId = 5006, Level = LogLevel.Warning, Message = "Active Directory refused a profile change for {Account}: {Result} ({Reason}).")]
    private static partial void LogWriteRefused(ILogger logger, string account, string result, string reason);
}
