using Ship.Broker.Core.Family;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// A user's Organization tab, with ADUC's Telephones and Address tabs folded in: job title, department, company, manager,
/// office, phone numbers and address as attribute rows (read, checked and written like the All attributes tab, as the admin),
/// and the user's direct reports.
/// </summary>
public sealed class AdminOrganizationTabs(AdminObjects objects, AdminAttributeSheets sheets, FamilyGate family, FamilyKids kids)
{
    private const string DirectReports = "directReports";
    private const string Secretary = "secretary";

    /// <summary>The attributes the tab shows, in the order it shows them.</summary>
    public static IReadOnlyList<string> Attributes { get; } =
    [
        "title", "department", "company", "manager", "physicalDeliveryOfficeName",
        "telephoneNumber", "otherTelephone", "mobile", "otherMobile", "homePhone", "otherHomePhone", "pager", "otherPager",
        "facsimileTelephoneNumber", "otherFacsimileTelephoneNumber", "ipPhone", "otherIpPhone", "info",
        "streetAddress", "postOfficeBox", "l", "st", "postalCode", "co", "c", "countryCode",
    ];

    /// <summary>
    /// The country is three attributes that belong together (c, co and countryCode, as ADUC sets them); the tab shows it, and
    /// it's changed in All attributes.
    /// </summary>
    public static IReadOnlySet<string> ShownOnly { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "c", "co", "countryCode" };

    public const string ShownOnlyReason = "Change the country in All attributes, where c, co and countryCode are set together.";

    /// <summary>The attributes a change from this tab may name.</summary>
    public static bool IsEditable(string name) => Attributes.Contains(name, StringComparer.OrdinalIgnoreCase) && !ShownOnly.Contains(name);

    /// <summary>The tab as the admin can read it, with what it was built from; null when the user isn't there (or not visible).</summary>
    public async Task<(AdminSheetSource Source, AdminOrganizationTab Tab)?> ReadAsync(AdminSession editor, AdminTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(editor);
        var admin = editor.Account;
        if (await sheets.ReadAsync(admin, target, cancellationToken, Attributes) is not { } source)
        {
            return null;
        }

        var sheet = sheets.Build(source, curated: true, editor);
        var rows = sheet.Attributes.ToDictionary(row => row.Name, StringComparer.OrdinalIgnoreCase);
        var fields = Attributes.Where(rows.ContainsKey).Select(name => rows[name])
            .Select(row => ShownOnly.Contains(row.Name) && row.IsWritable ? row with { IsWritable = false, ReadOnlyReason = ShownOnlyReason, NeedsRecentSignIn = false } : row)
            .ToList();

        if (objects.Rules.NeverRead.Contains(DirectReports))
        {
            return (source, await WithFamilyAsync(admin, new AdminOrganizationTab(source.Summary, sheet.EditingNote, fields, [], false, "Hidden by the broker policy."), cancellationToken));
        }

        var (reports, truncated) = await DirectReportsAsync(admin, source.Summary.Id, cancellationToken);
        return (source, await WithFamilyAsync(admin, new AdminOrganizationTab(source.Summary, sheet.EditingNote, fields, reports, truncated), cancellationToken));
    }

    // With the Secretary parent link the manager says nothing about family: the parents and children come from secretary.
    private async Task<AdminOrganizationTab> WithFamilyAsync(DirectoryAccount admin, AdminOrganizationTab tab, CancellationToken cancellationToken)
    {
        if (family.PolicyOrNull is not { Enabled: true, ParentAttribute: FamilyParentLink.Secretary } policy || !kids.Directory.FamilyAvailable)
        {
            return tab;
        }

        if (objects.Rules.NeverRead.Contains(Secretary))
        {
            return tab with { Parents = [], Children = [], ParentsNote = "Hidden by the broker policy." };
        }

        var entry = await objects.Directory.ReadAsync(admin, AdminTarget.FromGuid(tab.Target.Id), [Secretary], FamilyKids.MaxParentValues, cancellationToken);
        var parentIds = entry?.Texts(Secretary).Select(AdminObjectText.ParseLink).Select(link => link.Id).OfType<Guid>().Distinct().ToList() ?? [];
        var (found, more) = await kids.SearchByParentDnAsync(policy, tab.Target.DistinguishedName, cancellationToken);
        var childIds = found.Select(kid => kid.Id).Where(id => id != tab.Target.Id).ToList();
        return tab with
        {
            Parents = await VisibleAsync(admin, parentIds, cancellationToken),
            Children = await VisibleAsync(admin, childIds, cancellationToken),
            ChildrenTruncated = more,
        };
    }

    private async Task<List<AdminObjectSummary>> VisibleAsync(DirectoryAccount admin, List<Guid> ids, CancellationToken cancellationToken)
    {
        var found = await objects.ResolveAsync(admin, ids, cancellationToken);
        return [.. ids.Where(found.ContainsKey).Select(id => found[id]).OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase)];
    }

    /// <summary>
    /// The direct reports the admin can see, up to <see cref="AdminOrganizationTab.MaxDirectReports"/> of them, counted after
    /// leaving out the ones the admin can't see, and looking at no more than <see cref="AdminAttributeSheets.MaxValuesShown"/>.
    /// </summary>
    private async Task<(List<AdminObjectSummary> Reports, bool Truncated)> DirectReportsAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken)
    {
        if (await objects.Directory.ReadAsync(admin, AdminTarget.FromGuid(user), [DirectReports], AdminAttributeSheets.MaxValuesShown, cancellationToken) is not { } entry)
        {
            return ([], false);
        }

        var ids = entry.Texts(DirectReports).Select(AdminObjectText.ParseLink).Select(link => link.Id).OfType<Guid>().Distinct().ToList();
        var reports = new List<AdminObjectSummary>();
        const int batch = 100;
        var looked = 0;
        while (looked < ids.Count && reports.Count < AdminOrganizationTab.MaxDirectReports)
        {
            var next = ids.Skip(looked).Take(batch).ToList();
            looked += next.Count;
            var found = await objects.ResolveAsync(admin, next, cancellationToken);
            reports.AddRange(next.Where(found.ContainsKey).Select(id => found[id]));
        }

        var truncated = reports.Count > AdminOrganizationTab.MaxDirectReports || looked < ids.Count || entry.IsTruncated(DirectReports);
        return ([.. reports.Take(AdminOrganizationTab.MaxDirectReports).OrderBy(report => report.Name, StringComparer.CurrentCultureIgnoreCase)], truncated);
    }
}
