using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;

namespace Ship.Tests.Hosting;

/// <summary>The Dock manifest schema as published (docs/dock/dock-app.schema.json), for checking SHIP's manifest against it.</summary>
internal static class DockSchema
{
    private static readonly Lazy<JsonSchema> Schema = new(() =>
        JsonSchema.FromText(File.ReadAllText(DocPath("dock-app.schema.json")), new BuildOptions { SchemaRegistry = new SchemaRegistry() }));

    /// <summary>A file in docs/dock.</summary>
    public static string DocPath(string name)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return Path.Combine(directory.FullName, "docs", "dock", name);
    }

    /// <summary>Where the manifest breaks the schema (empty when it's valid).</summary>
    public static IReadOnlyList<string> Validate(JsonNode manifest)
    {
        using var document = JsonDocument.Parse(manifest.ToJsonString());
        var results = Schema.Value.Evaluate(document.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List, RequireFormatValidation = true });
        return results.IsValid
            ? []
            : [.. (results.Details ?? []).Where(detail => detail.Errors is { Count: > 0 })
                .SelectMany(detail => detail.Errors!.Select(error => $"{detail.InstanceLocation}: {error.Key} {error.Value}"))
                .DefaultIfEmpty("invalid")];
    }
}
