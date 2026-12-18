using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>A template checked against the directory just now: its container, groups and encoded values, or why it can't be used.</summary>
/// <param name="Values">The template's attribute values as Active Directory stores them, by lDAPDisplayName.</param>
/// <param name="Problems">Everything wrong with it, each tied to the setting it's about; empty when it can be used.</param>
public sealed record ResolvedTemplate(
    AdminTemplate Template,
    AdminEntry? DefaultContainer,
    IReadOnlyList<AdminEntry> Groups,
    IReadOnlyList<KeyValuePair<string, string>> Values,
    IReadOnlyList<(string Setting, string Message)> Problems)
{
    public string? Problem => Problems.Count == 0 ? null : string.Join(" ", Problems.Select(problem => problem.Message));
}

/// <summary>
/// Checks templates against the directory, as the admin using them: the default OU and the groups must resolve to exactly
/// one object of the right kind (a name that resolves to nothing never falls back to anything), and every attribute value
/// must be allowed for the kind of object and fit the attribute's syntax in the schema. Used when a template is saved in
/// Settings, offered in the wizard and used to create an object.
/// </summary>
public sealed partial class AdminTemplates(
    IAdminCreateDirectory directory, AdminSchemaCache schemaCache, AdminReadRules rules, IOptionsMonitor<AdminTemplatesPolicy> policy, ILogger<AdminTemplates> logger)
{
    /// <summary>The templates as the policy is now, or null when the <c>AdminTemplates</c> section can't be used (it breaks its rules).</summary>
    public AdminTemplatesPolicy? Policy => policy.CurrentOrNull();

    /// <summary>Whether templates can be checked against the directory here (not in direct LDAP mode, where objects aren't created).</summary>
    public bool IsAvailable => directory.IsAvailable;

    /// <summary>The structural class objects of each kind are created with.</summary>
    public static string ObjectClass(AdminNewObjectKind kind) => kind switch
    {
        AdminNewObjectKind.User => "user",
        AdminNewObjectKind.Group => "group",
        AdminNewObjectKind.OrganizationalUnit => "organizationalUnit",
        AdminNewObjectKind.Contact => "contact",
        AdminNewObjectKind.Computer => "computer",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    /// <summary>Checks <paramref name="template"/> as <paramref name="admin"/>; <paramref name="log"/> records a template that can't be used (event 7256).</summary>
    public async Task<ResolvedTemplate> ResolveAsync(DirectoryAccount admin, AdminTemplate template, bool log, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(template);
        var problems = new List<(string, string)>();
        var values = await ValuesAsync(admin, template, problems, cancellationToken);

        AdminEntry? container = null;
        if (!string.IsNullOrWhiteSpace(template.DefaultOu))
        {
            var dn = template.DefaultOu.Trim();
            container = await FindOneAsync(admin, AdminLookup.ByDistinguishedName(dn), cancellationToken);
            if (container is null)
            {
                problems.Add((nameof(AdminTemplate.DefaultOu), $"The default OU {dn} wasn't found, or you can't see it."));
            }
            else if (AdminCreateContainers.Problem(template.Kind, container) is { } wrong)
            {
                problems.Add((nameof(AdminTemplate.DefaultOu), $"The default OU {dn} can't be used: {wrong}"));
                container = null;
            }
        }

        var groups = new List<AdminEntry>();
        foreach (var name in template.Groups.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()))
        {
            var lookup = LooksLikeDistinguishedName(name) ? AdminLookup.ByDistinguishedName(name) : AdminLookup.BySamAccountName(name);
            if (await FindOneAsync(admin, lookup, cancellationToken) is not { } group ||
                AdminObjectText.KindOf(group.Texts("objectClass")) != AdminObjectKind.Group)
            {
                problems.Add((nameof(AdminTemplate.Groups), $"The group {name} wasn't found (or more than one has that name), or you can't see it."));
                continue;
            }

            groups.Add(group);
        }

        if (template.Kind == AdminNewObjectKind.User && template.UpnSuffix?.Trim() is { Length: > 0 } suffix &&
            !(await directory.UpnSuffixesAsync(cancellationToken)).Contains(suffix, StringComparer.OrdinalIgnoreCase))
        {
            problems.Add((nameof(AdminTemplate.UpnSuffix), $"{suffix} isn't the AD DNS domain or one of the forest's UPN suffixes."));
        }

        var resolved = new ResolvedTemplate(template, container, groups, values, problems);
        if (log && resolved.Problem is { } problem)
        {
            LogUnusable(logger, template.Name, template.Kind.ToString(), admin.SamAccountName, problem);
        }

        return resolved;
    }

    /// <summary>The template's values encoded for the schema, adding a problem for each that doesn't fit.</summary>
    private async Task<List<KeyValuePair<string, string>>> ValuesAsync(
        DirectoryAccount admin, AdminTemplate template, List<(string, string)> problems, CancellationToken cancellationToken)
    {
        var values = new List<KeyValuePair<string, string>>();
        var attributes = template.Attributes.Where(attribute => attribute is not null).ToList();
        if (attributes.Count == 0)
        {
            return values;
        }

        var schema = await schemaCache.GetAsync(admin, cancellationToken);
        if (schema.ClassCount == 0)
        {
            problems.Add((nameof(AdminTemplate.Attributes), "The directory schema couldn't be read, so the attribute values can't be checked."));
            return values;
        }

        var (allowedByClass, _) = schema.AllowedFor([ObjectClass(template.Kind)]);
        var allowList = AdminTemplateDefaults.For(template.Kind);
        var neverWrite = rules.NeverRead;
        foreach (var attribute in attributes)
        {
            var name = attribute.Attribute.Trim();
            var definition = schema.Attribute(name);
            var syntax = definition is null ? AdminAttributeSyntax.Other : AdminAttributeRules.SyntaxOf(definition);
            string? problem = null;
            if (!allowList.Contains(name) || neverWrite.Contains(name) || AdminAttributeRules.NeverWrite.Contains(name))
            {
                problem = $"{name} can't be set by a template for this kind of object.";
            }
            else if (definition is null || !allowedByClass.Contains(definition.Name))
            {
                problem = $"{name} isn't an attribute this kind of object has in the directory's schema.";
            }
            else if (definition.IsSystemOnly || definition.IsConstructed || definition.IsBackLink || syntax is not (AdminAttributeSyntax.Text or AdminAttributeSyntax.Number))
            {
                problem = $"{name} isn't a plain text or number attribute, so templates can't set it.";
            }
            else if (AdminAttributeSheets.Encode(syntax, definition, attribute.Value) is { Message: { } message })
            {
                problem = $"The value for {name} doesn't fit: {message}";
            }

            if (problem is not null)
            {
                problems.Add((nameof(AdminTemplate.Attributes), problem));
                continue;
            }

            values.Add(new(definition!.Name, AdminAttributeSheets.Encode(syntax, definition, attribute.Value).Value!));
        }

        return values;
    }

    private async Task<AdminEntry?> FindOneAsync(DirectoryAccount admin, AdminLookup lookup, CancellationToken cancellationToken)
    {
        var found = await directory.FindAsync(admin, lookup, rules.Without(AdminCreateContainers.Attributes), cancellationToken);
        return found.Count == 1 && AdminObjects.Id(found[0]) is not null ? found[0] : null;
    }

    private static bool LooksLikeDistinguishedName(string name) => name.Contains('=', StringComparison.Ordinal) && name.Contains(',', StringComparison.Ordinal);

    [LoggerMessage(EventId = 7256, Level = LogLevel.Warning, Message = "Object template {Template} ({Kind}) can't be used by admin {Admin}: {Problem}")]
    private static partial void LogUnusable(ILogger logger, string template, string kind, string admin, string problem);
}
