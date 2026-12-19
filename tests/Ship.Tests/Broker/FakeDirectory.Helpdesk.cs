using Ship.Broker.Core;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.People;
using Ship.Channel;

namespace Ship.Tests.Broker;

// The helpdesk: searches under the scope OUs over the admin console's users, and recovery details for those users.
internal sealed partial class FakeDirectory : IHelpdeskDirectory
{
    public const string AdminGroupSid = "S-1-5-21-100-200-300-1450";

    /// <summary>False acts like direct LDAP mode, where nothing runs as the signed-in user.</summary>
    public bool ActsAsUser { get; set; } = true;

    /// <summary>Every helpdesk search: "bases by helpdesk-sam".</summary>
    public List<string> HelpdeskSearches { get; } = [];

    public Task<HelpdeskSearchHits> SearchUsersAsync(DirectoryAccount helpdesk, HelpdeskSearch search, CancellationToken cancellationToken)
    {
        HelpdeskSearches.Add($"{string.Join("; ", search.Bases)} by {helpdesk.SamAccountName}");
        var found = new List<HelpdeskFoundUser>();
        foreach (var searchBase in search.Bases)
        {
            foreach (var user in _adminUsers.Where(user => PeopleDirectoryText.IsWithin(user.DistinguishedName, searchBase)))
            {
                if (found.Count >= search.SizeLimit)
                {
                    break;
                }

                var summary = user.Summary;
                // Mail is only matched when the broker's filter asks for it.
                var mail = search.LdapFilter.Contains("(mail=", StringComparison.Ordinal) ? summary.Mail : null;
                var matches = search.Text.Length == 0 || new[] { summary.DisplayName, summary.SamAccountName, summary.UserPrincipalName, mail }
                    .Any(value => value?.Contains(search.Text, StringComparison.OrdinalIgnoreCase) == true);
                var hit = new HelpdeskFoundUser(summary, user.DistinguishedName);
                if (matches && search.Accepts(hit))
                {
                    found.Add(hit);
                }
            }
        }

        return Task.FromResult(new HelpdeskSearchHits(found, StoppedEarly: false));
    }

    /// <summary>
    /// Gives an admin console user the account and recovery details the helpdesk reads with the broker's rights (and a
    /// password, so they can sign in), and makes the admin group findable by SID.
    /// </summary>
    public DirectoryAccount AddHelpdeskTarget(AdminUserDetails user, string? recoveryEmail, int adminCount = 0, IReadOnlyList<string>? groups = null)
    {
        var summary = user.Summary;
        var account = new DirectoryAccount(summary.Sid, summary.SamAccountName, summary.UserPrincipalName, summary.DisplayName, user.DistinguishedName, summary.Enabled);
        Replace(account);
        Recovery[account.Sid] = (recoveryEmail, adminCount, groups ?? [DomainUsers]);
        GroupSids[AdminGroup] = AdminGroupSid;
        return account;
    }
}
