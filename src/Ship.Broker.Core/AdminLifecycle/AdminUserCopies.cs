using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// What a copy of a user takes from the original: the attributes the policy lists that the schema lets SHIP write on a new
/// user (text, numbers and links to other objects), minus anything identifying, secret, hidden or read-only; and the groups.
/// </summary>
public sealed class AdminUserCopies(AdminObjects objects, AdminSchemaCache schemaCache, IOptionsMonitor<AdminPolicy> adminPolicy)
{
    /// <summary>The structural class of every copy.</summary>
    public static readonly IReadOnlyList<string> UserClasses = ["top", "person", "organizationalPerson", "user"];

    /// <summary>
    /// The attributes a copy may set, by name, with their schema definitions: listed in <paramref name="policy"/>, never
    /// identifying or secret, not hidden or read-only in the Admin policy, allowed on a user, written by people (not by Active
    /// Directory) and text, a number or a link.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, AttributeDefinition>> CopyableAsync(DirectoryAccount admin, AdminLifecyclePolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var schema = await schemaCache.GetAsync(admin, cancellationToken);
        if (schema.ClassCount == 0)
        {
            throw new InvalidOperationException("The directory schema couldn't be read.");
        }

        var (allowed, _) = schema.AllowedFor(UserClasses);
        var neverRead = objects.Rules.NeverRead;
        var readOnly = adminPolicy.CurrentValue.ReadOnly;
        var copyable = new Dictionary<string, AttributeDefinition>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in policy.CopyAttributes.Select(name => name?.Trim()).OfType<string>())
        {
            if (AdminLifecyclePolicy.IsNeverCopied(name) || neverRead.Contains(name) || readOnly.Contains(name) || !allowed.Contains(name) ||
                schema.Attribute(name) is not { IsSystemOnly: false, IsConstructed: false, IsBackLink: false } attribute ||
                AdminAttributeRules.SyntaxOf(attribute) is not (AdminAttributeSyntax.Text or AdminAttributeSyntax.Number or AdminAttributeSyntax.DistinguishedName))
            {
                continue;
            }

            copyable.TryAdd(attribute.Name, attribute);
        }

        return copyable;
    }

    /// <summary>
    /// Up to <paramref name="max"/> groups among <paramref name="links"/> (a memberOf list) that the admin can see, in
    /// order, looked up a batch at a time so groups the admin can't see don't use up the limit. More is true when there
    /// were more visible groups than that.
    /// </summary>
    public async Task<(IReadOnlyList<AdminObjectSummary> Groups, bool More)> GroupsAsync(DirectoryAccount admin, IReadOnlyList<AdminObjectLink> links, int max, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(links);
        var ids = links.Select(link => link.Id).OfType<Guid>().Distinct().ToList();
        var groups = new List<AdminObjectSummary>();
        const int Batch = 100;
        for (var start = 0; start < ids.Count; start += Batch)
        {
            var batch = ids.Skip(start).Take(Batch).ToList();
            var resolved = await objects.ResolveAsync(admin, batch, cancellationToken);
            foreach (var id in batch)
            {
                if (resolved.TryGetValue(id, out var summary) && summary.Kind == AdminObjectKind.Group)
                {
                    if (groups.Count == max)
                    {
                        return (groups, true);
                    }

                    groups.Add(summary);
                }
            }
        }

        return (groups, false);
    }
}
