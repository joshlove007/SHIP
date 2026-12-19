using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.History;

/// <summary>
/// An object's attribute history from its replication metadata, read as the admin. Hidden attributes (the Admin policy's
/// HiddenAttributes) are left out altogether; secrets (passwords, LAPS, security answers, authenticator keys, ...) only say
/// when they changed, and the password attributes Active Directory keeps together read as one "password changed".
/// </summary>
public sealed class AttributeHistory(AdminObjects objects)
{
    /// <summary>What Active Directory writes when a password is set; shown as one change.</summary>
    public static IReadOnlySet<string> PasswordAttributes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "unicodePwd", "ntPwdHistory", "lmPwdHistory", "dBCSPwd", "supplementalCredentials",
    };

    /// <summary>The history; <see cref="AdminAttributeHistory.Unreadable"/> counts the metadata values left out.</summary>
    public async Task<AdminAttributeHistory> ReadAsync(DirectoryAccount admin, AdminObjectState state, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(state);
        var hidden = objects.Rules.Hidden.Where(name => !AdminPolicy.DecisionAttributes.Contains(name)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var secret = objects.Rules.NeverRead;
        var entry = await objects.ReadInDomainAsync(admin, AdminTarget.FromGuid(state.Id),
            objects.Rules.Without([ReplicationMetadata.AttributeMetadataName, ReplicationMetadata.ValueMetadataName]), AdminObjects.MaxValues, cancellationToken);
        if (entry is null)
        {
            return new AdminAttributeHistory(state.Id, [], [], false, 0);
        }

        var unreadable = 0;
        var attributes = new List<AdminAttributeChange>();
        var passwords = new List<AttributeMetadata>();
        foreach (var raw in entry.Raw(ReplicationMetadata.AttributeMetadataName))
        {
            if (ReplicationMetadata.ParseAttribute(raw) is not { } metadata)
            {
                unreadable++;
                continue;
            }

            if (hidden.Contains(metadata.Attribute))
            {
                continue;
            }

            if (PasswordAttributes.Contains(metadata.Attribute))
            {
                passwords.Add(metadata);
                continue;
            }

            attributes.Add(new AdminAttributeChange(
                metadata.Attribute,
                secret.Contains(metadata.Attribute) ? AdminAttributeChangeKind.Secret : AdminAttributeChangeKind.Value,
                metadata.Changed,
                metadata.Version,
                ReplicationMetadata.ServerName(metadata.Server),
                metadata.InvocationId));
        }

        if (passwords.Count > 0)
        {
            // The latest of them says when the password was set; unicodePwd's version says how often.
            var latest = passwords.OrderByDescending(metadata => metadata.Changed ?? DateTimeOffset.MinValue).First();
            var version = passwords.FirstOrDefault(metadata => string.Equals(metadata.Attribute, "unicodePwd", StringComparison.OrdinalIgnoreCase))?.Version ??
                passwords.Max(metadata => metadata.Version);
            attributes.Add(new AdminAttributeChange("unicodePwd", AdminAttributeChangeKind.Password, latest.Changed, version,
                ReplicationMetadata.ServerName(latest.Server), latest.InvocationId));
        }

        var values = new List<AdminValueChange>();
        foreach (var raw in entry.Raw(ReplicationMetadata.ValueMetadataName))
        {
            if (ReplicationMetadata.ParseValue(raw) is not { } metadata)
            {
                unreadable++;
                continue;
            }

            if (hidden.Contains(metadata.Attribute))
            {
                continue;
            }

            values.Add(new AdminValueChange(
                metadata.Attribute,
                secret.Contains(metadata.Attribute) || PasswordAttributes.Contains(metadata.Attribute) ? null : Link(metadata.Value),
                metadata.Deleted is not null,
                metadata.Created,
                metadata.Deleted,
                metadata.Changed,
                metadata.Version,
                ReplicationMetadata.ServerName(metadata.Server),
                metadata.InvocationId));
        }

        return new AdminAttributeHistory(
            state.Id,
            [.. attributes.OrderByDescending(change => change.Changed ?? DateTimeOffset.MinValue).ThenBy(change => change.Attribute, StringComparer.OrdinalIgnoreCase)],
            [.. values.OrderByDescending(change => change.Changed ?? DateTimeOffset.MinValue).ThenBy(change => change.Value?.Name, StringComparer.CurrentCultureIgnoreCase)],
            entry.IsTruncated(ReplicationMetadata.ValueMetadataName),
            unreadable);
    }

    // The metadata names the value by DN (in extended form when Active Directory adds the GUID); a deleted object's name loses
    // the mark Active Directory adds to it.
    private static AdminObjectLink Link(string value)
    {
        var link = AdminObjectText.ParseLink(value);
        var (name, deleted) = ReplicationMetadata.WithoutDeletedMark(link.Name);
        return deleted ? link with { Name = name + " (deleted)" } : link;
    }
}
