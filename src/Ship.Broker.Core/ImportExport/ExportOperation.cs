using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Queries;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// <see cref="AdminImportExportOperations.Export"/>: reads the objects of a list (Users, Groups, Computers, with the search
/// typed) or of a query, as the admin, with the attributes the admin chose, for a CSV or LDIF download. Every attribute is
/// checked first (<see cref="ExportAttributes"/>), secrets and hidden attributes are refused, objects of kinds the policy
/// doesn't allow are left out, and the export is sent in parts (<see cref="ExportParts"/>). Audited as event 7680, naming the
/// attributes, never a value.
/// </summary>
internal sealed partial class ExportOperation(
    ImportExportAccess access, IQueryDirectory directory, AdminObjects objects, AdminSchemaCache schemaCache, QueryRunner queries,
    IOptionsMonitor<QueriesPolicy> queriesPolicy, ExportParts parts, ILogger<ExportOperation> logger) : IBrokerOperation
{
    public string Name => AdminImportExportOperations.Export;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminExportRequest>(request, out var input) || !IsValid(input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, ImportExportAccess.Need.Export, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        var neverRead = objects.Rules.NeverRead;
        var schema = await schemaCache.GetAsync(admin!.Account, cancellationToken);
        if (schema.ClassCount == 0)
        {
            throw new InvalidOperationException("The directory schema couldn't be read.");
        }

        var attributes = new List<AttributeDefinition>();
        foreach (var name in input.Attributes)
        {
            var (attribute, problem) = ExportAttributes.Check(name.Trim(), schema, neverRead);
            if (problem is not null)
            {
                return access.Refuse(request, admin, AdminImportExportErrorCodes.AttributeRefused, problem, $"{name.Trim()} can't be exported");
            }

            if (!attributes.Contains(attribute!))
            {
                attributes.Add(attribute!);
            }
        }

        string title;
        string filter;
        Func<AdminEntry, bool>? keep = null;
        IReadOnlyList<string> queryAttributes = [];
        if (input.List is { } list)
        {
            if (KindOf(list) is not { } kind || !policy!.Kinds.Contains(kind))
            {
                return access.Refuse(request, admin, AdminImportExportErrorCodes.KindNotAllowed, "This kind of object can't be exported here (Settings, Import and export).",
                    $"{list} isn't in ImportExport:AllowedObjectTypes");
            }

            var search = input.Search?.Trim();
            // The Users list searches its own way (the sign-in name too, advanced objects included), so its export matches what it shows.
            filter = list == AdminObjectFilter.User
                ? AdminDirectoryText.UserSearchFilter(search, hidden: neverRead)
                : AdminObjectText.Filter(list, search, containersOnly: false, advanced: false, neverRead);
            title = string.IsNullOrEmpty(search) ? Plural(kind) : $"{Plural(kind)} matching {search}";
        }
        else
        {
            if (queriesPolicy.CurrentOrNull() is not { Enabled: true })
            {
                return access.Refuse(request, admin, AdminQueryErrorCodes.QueriesDisabled, "Queries are turned off (or their settings can't be used), so query results can't be exported.",
                    "the Queries section is off or can't be used");
            }

            CompiledQuery? compiled;
            (string Code, string Message, string Reason)? problem;
            try
            {
                (compiled, _, problem) = await queries.CompileAsync(admin, new AdminQueryRunRequest(input.Session, input.Query, input.Parameters, input.Custom), cancellationToken);
            }
            catch (SavedQueryStoreException)
            {
                return access.Refuse(request, admin, AdminQueryErrorCodes.StoreUnavailable, "Saved queries can't be read on the domain controller right now.", "saved queries can't be read");
            }

            if (problem is { } refused)
            {
                return access.Refuse(request, admin, refused.Code, refused.Message, refused.Reason);
            }

            filter = compiled!.LdapFilter;
            keep = compiled.Keep;
            queryAttributes = compiled.Attributes;
            title = compiled.Title;
        }

        var read = objects.Rules.Without(AdminObjects.SummaryAttributes.Concat(queryAttributes).Concat(attributes.Select(attribute => attribute.Name)).Distinct(StringComparer.OrdinalIgnoreCase));
        var found = await directory.SearchAsync(admin.Account, new QuerySearch(filter, read, policy!.MaxExportRows), cancellationToken);
        var kinds = policy.Kinds;
        var matched = found.Entries.Where(entry => keep?.Invoke(entry) != false).Select(entry => (Entry: entry, Summary: AdminObjects.ToSummary(entry))).ToList();
        var readable = matched.Where(pair => pair.Summary is not null).DistinctBy(pair => pair.Summary!.Id).ToList();
        // Matches without a readable objectGUID, and objects of kinds the policy leaves out, are counted so the file says it's incomplete.
        var leftOut = matched.Count(pair => pair.Summary is null) + readable.Count(pair => !kinds.Contains(pair.Summary!.Kind));
        var rows = readable
            .Where(pair => kinds.Contains(pair.Summary!.Kind))
            .OrderBy(pair => pair.Summary!.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(pair => pair.Summary!.DistinguishedName, StringComparer.OrdinalIgnoreCase)
            .Select(pair => new AdminExportRow(pair.Summary!.Id, pair.Summary.Kind, pair.Entry.DistinguishedName, [.. attributes.Select(attribute => Values(pair.Entry, attribute))]))
            .ToList();
        var partial = rows.Any(row => row.Values.Any(values => values.Partial));
        var names = attributes.Select(attribute => attribute.Name).ToList();
        var listed = string.Join(", ", names);
        LogExported(logger, admin.Account.SamAccountName, rows.Count, title, input.Format == AdminExportFormat.Ldif ? "LDIF" : "CSV", listed,
            found.More ? " (stopped at the most an export holds)" : string.Empty);
        return BrokerResponse.Ok(request.Id, parts.Start(admin.Account.Sid, new AdminExportPage(title, names, rows, rows.Count, found.More, leftOut, partial, null)));
    }

    /// <summary>One attribute's values as a spreadsheet shows them, with the bytes for LDIF when they're binary.</summary>
    internal static AdminExportValues Values(AdminEntry entry, AttributeDefinition attribute)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(attribute);
        var raw = entry.Raw(attribute.Name);
        if (raw.Count == 0)
        {
            return AdminExportValues.None;
        }

        var partial = entry.IsTruncated(attribute.Name);
        var syntax = AdminAttributeRules.SyntaxOf(attribute);
        switch (syntax)
        {
            case AdminAttributeSyntax.DistinguishedName:
                return new AdminExportValues([.. raw.Select(value => AdminObjectText.ParseLink(System.Text.Encoding.UTF8.GetString(value)).DistinguishedName)], null, partial);
            case AdminAttributeSyntax.Sid:
                return new AdminExportValues([.. raw.Select(value => AdminObjectText.SidText(value) ?? Convert.ToHexString(value))], [.. raw.Select(Convert.ToBase64String)], partial);
            case AdminAttributeSyntax.OctetString or AdminAttributeSyntax.Other:
                var guid = AdminAttributeRules.FormatOf(attribute.Name, syntax) == AdminAttributeFormat.UniqueId;
                return new AdminExportValues(
                    [.. raw.Select(value => guid && value.Length == 16 ? new Guid(value).ToString("D") : Convert.ToBase64String(value))],
                    [.. raw.Select(Convert.ToBase64String)], partial);
            default:
                return new AdminExportValues([.. raw.Select(value => System.Text.Encoding.UTF8.GetString(value))], null, partial);
        }
    }

    private static bool IsValid(AdminExportRequest input) =>
        input.Attributes is { Count: > 0 and <= AdminExportRequest.MaxAttributes } && input.Attributes.All(name => ExportAttributes.IsName(name?.Trim())) &&
        Enum.IsDefined(input.Format) &&
        (input.List is not null ? 1 : 0) + (input.Query is not null ? 1 : 0) + (input.Custom is not null ? 1 : 0) == 1 &&
        (input.List is null || Enum.IsDefined(input.List.Value)) &&
        (input.Search is null || (input.List is not null && AdminObjectText.IsValidQuery(input.Search, AdminExportRequest.MaxSearchLength))) &&
        (input.Parameters is null || (input.Query is not null && input.Parameters.Count <= AdminQueryRunRequest.MaxParameters &&
            input.Parameters.All(pair => pair.Key is { Length: > 0 and <= 32 } && pair.Value is { Length: <= AdminQueryRunRequest.MaxParameterLength }))) &&
        (input.Query is null || (input.Query.Length is > 0 and <= 64 && input.Query.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')));

    private static AdminObjectKind? KindOf(AdminObjectFilter filter) => filter switch
    {
        AdminObjectFilter.User => AdminObjectKind.User,
        AdminObjectFilter.Group => AdminObjectKind.Group,
        AdminObjectFilter.Computer => AdminObjectKind.Computer,
        AdminObjectFilter.Contact => AdminObjectKind.Contact,
        _ => null,
    };

    private static string Plural(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => "Users",
        AdminObjectKind.Group => "Groups",
        AdminObjectKind.Computer => "Computers",
        _ => "Contacts",
    };

    [LoggerMessage(EventId = 7680, Level = LogLevel.Information, Message = "Admin {Admin} exported {Count} objects ({Source}) as {Format} with the attributes {Attributes}{Truncated}.")]
    private static partial void LogExported(ILogger logger, string admin, int count, string source, string format, string attributes, string truncated);
}
