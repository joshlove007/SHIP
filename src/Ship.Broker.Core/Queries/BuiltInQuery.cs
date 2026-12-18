using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// One query of the built-in pack: a fixed, server-side definition the portal only names by <see cref="Id"/> and gives
/// parameter values for.
/// </summary>
/// <param name="FilterAttributes">Every attribute the filter or <see cref="Keep"/> compares, so a query that would reveal a hidden attribute is refused.</param>
/// <param name="NeedsPasswordAge">Reads the domain's maximum password age, for accounts where Active Directory doesn't compute an expiry.</param>
internal sealed record BuiltInQuery(
    string Id,
    string Name,
    string Category,
    string Explanation,
    AdminQueryObjectKind? Kind,
    IReadOnlyList<AdminQueryParameter> Parameters,
    IReadOnlyList<string> FilterAttributes,
    Func<QueryContext, string> Filter,
    IReadOnlyList<Func<QueryContext, CompiledColumn>> Columns,
    Func<AdminEntry, QueryContext, bool>? Keep = null,
    bool NeedsPasswordAge = false)
{
    /// <summary>The attribute that keeps it from running here, or null when it can run.</summary>
    public string? HiddenAttribute(IReadOnlySet<string> neverRead) => FilterAttributes.FirstOrDefault(neverRead.Contains);

    public AdminQueryDefinition Describe(IReadOnlySet<string> neverRead)
    {
        var context = new QueryContext(DateTimeOffset.UnixEpoch, Parameters.ToDictionary(parameter => parameter.Name, parameter => parameter.Default));
        return new AdminQueryDefinition(
            Id,
            Name,
            Category,
            Explanation,
            Kind,
            Parameters,
            [.. Columns.Select(column => column(context).Column)],
            HiddenAttribute(neverRead) is { } hidden ? $"It needs {hidden}, which the broker policy hides." : null);
    }

    public CompiledQuery Compile(QueryContext context) =>
        new(Name, Filter(context), [.. Columns.Select(column => column(context))], FilterAttributes, Keep is null ? null : entry => Keep(entry, context));

    /// <summary>
    /// The values for the parameters: the ones given, checked against their type and range, and the defaults for the rest.
    /// Null with the reason when one doesn't fit or isn't a parameter of this query.
    /// </summary>
    public (IReadOnlyDictionary<string, string>? Values, string? Problem) Resolve(IReadOnlyDictionary<string, string>? given)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        if (given?.Keys.FirstOrDefault(name => Parameters.All(parameter => parameter.Name != name)) is { } unknown)
        {
            return (null, $"This query has no setting called {unknown}.");
        }

        foreach (var parameter in Parameters)
        {
            var text = given?.GetValueOrDefault(parameter.Name)?.Trim();
            if (string.IsNullOrEmpty(text))
            {
                values[parameter.Name] = parameter.Default;
                continue;
            }

            if (parameter.Type == AdminQueryParameterType.Days)
            {
                if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var days) || days < parameter.Min || days > parameter.Max)
                {
                    return (null, $"{parameter.Label}: choose a number from {parameter.Min} to {parameter.Max}.");
                }

                values[parameter.Name] = days.ToString(CultureInfo.InvariantCulture);
            }
            else
            {
                if (text.Length < parameter.Min || text.Length > parameter.Max || text.Any(char.IsControl))
                {
                    return (null, $"{parameter.Label}: use {parameter.Min} to {parameter.Max} characters.");
                }

                values[parameter.Name] = text;
            }
        }

        return (values, null);
    }
}
