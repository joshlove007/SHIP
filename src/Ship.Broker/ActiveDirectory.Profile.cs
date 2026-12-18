using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Ship.Broker.Core;
using Ship.Channel;

namespace Ship.Broker;

// Reading a user's own entry, as that user.
internal sealed partial class ActiveDirectory
{
    // Built on first use: static field initializers in different partial files run in no guaranteed order, so this
    // can't be a field that reads AccountAttributes (declared in ActiveDirectory.cs).
    private static string[] ProfileAttributes => field ??=
    [
        .. AccountAttributes,
        "givenName", "sn", "initials", "mail", "otherMailbox", "mobile", "title", "department", "company", "memberOf",
        "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "jpegPhoto", "thumbnailPhoto",
    ];

    public Task<UserProfile> ReadProfileAsUserAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            // S4U: a logon for the user without their password, valid only on this machine.
            using var identity = new WindowsIdentity($"{account.SamAccountName}@{_dnsDomain}");
            return WindowsIdentity.RunImpersonated(identity.AccessToken, () =>
            {
                using var connection = Open();
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                    account.DistinguishedName, "(objectClass=user)", SearchScope.Base, ProfileAttributes));
                return ToProfile(response.Entries[0]);
            });
        }, cancellationToken);

    private UserProfile ToProfile(SearchResultEntry entry)
    {
        var account = ToAccount(entry);
        var flags = int.TryParse(Text(entry, "userAccountControl"), CultureInfo.InvariantCulture, out var value) ? value : 0;
        var photo = Bytes(entry, "jpegPhoto") ?? Bytes(entry, "thumbnailPhoto");
        var pwdLastSet = Text(entry, "pwdLastSet");
        var computedExpiry = Text(entry, "msDS-UserPasswordExpiryTimeComputed");
        // pwdLastSet = 0 means "must change at next sign-in"; a computed expiry of Int64.MaxValue means it never expires.
        var mustChange = pwdLastSet == "0";
        var neverExpires = !mustChange && ((flags & DontExpirePassword) != 0 || computedExpiry == long.MaxValue.ToString(CultureInfo.InvariantCulture));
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
            [.. Texts(entry, "memberOf").Select(DistinguishedNames.FirstValue).Order(StringComparer.OrdinalIgnoreCase)],
            FileTime(pwdLastSet),
            FileTime(computedExpiry),
            neverExpires,
            mustChange,
            photo is null ? null : PhotoData.ToDataUrl(photo));
    }
}
