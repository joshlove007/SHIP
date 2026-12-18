using System.Buffers.Text;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Net.Http.Headers;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Queries;

/// <summary>
/// Saved queries and bulk actions: the broker client, and query results as a CSV download. Downloads go over HTTP rather
/// than the Blazor connection, and the broker runs the query again as the signed-in admin for each one.
/// </summary>
internal static class QueryEndpoints
{
    public const string ExportPath = "/admin/queries/export";

    private const string ParameterPrefix = "p.";
    private const int MaxCustomLength = 16 * 1024;

    public static void AddShipQueries(this WebApplicationBuilder builder) => builder.Services.AddSingleton<QueriesClient>();

    public static void MapShipQueries(this WebApplication app) => app.MapGet(ExportPath, ExportAsync).RequireAuthorization();

    /// <summary>The download link for a query's results.</summary>
    public static string ExportUrl(QuerySpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var query = new QueryBuilder();
        if (spec.Custom is { } custom)
        {
            query.Add("custom", Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(custom, ChannelProtocol.JsonOptions)));
        }
        else
        {
            query.Add("query", spec.Query ?? string.Empty);
            foreach (var (name, value) in spec.Parameters ?? new Dictionary<string, string>())
            {
                query.Add(ParameterPrefix + name, value);
            }
        }

        return ExportPath + query.ToQueryString();
    }

    /// <summary>The query a download link names, or null when it isn't one <see cref="ExportUrl"/> makes.</summary>
    public static QuerySpec? Parse(IQueryCollection query)
    {
        ArgumentNullException.ThrowIfNull(query);
        var parameters = query.Where(pair => pair.Key.StartsWith(ParameterPrefix, StringComparison.Ordinal)).ToList();
        if (query.Any(pair => pair.Value.Count != 1) || parameters.Count > AdminQueryRunRequest.MaxParameters ||
            query.Keys.Any(key => key is not ("query" or "custom") && !key.StartsWith(ParameterPrefix, StringComparison.Ordinal)))
        {
            return null;
        }

        if (query.TryGetValue("custom", out var custom))
        {
            if (query.ContainsKey("query") || parameters.Count > 0 || custom.ToString() is not { Length: > 0 and <= MaxCustomLength } text)
            {
                return null;
            }

            try
            {
                return JsonSerializer.Deserialize<AdminCustomQuery>(Base64Url.DecodeFromChars(text), ChannelProtocol.JsonOptions) is { } definition
                    ? QuerySpec.Builder(definition)
                    : null;
            }
            catch (Exception ex) when (ex is FormatException or JsonException)
            {
                return null;
            }
        }

        return query.TryGetValue("query", out var id) && id.ToString() is { Length: > 0 and <= 64 } name
            ? QuerySpec.BuiltIn(name, parameters.ToDictionary(pair => pair.Key[ParameterPrefix.Length..], pair => pair.Value.ToString(), StringComparer.Ordinal))
            : null;
    }

    private static async Task<IResult> ExportAsync(HttpContext context, QueriesClient queries, TimeProvider timeProvider)
    {
        // The answer is plain text either way; the not-found page would hide why.
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        // Who may see which results depends on who is signed in, so the browser must never keep a copy.
        context.Response.Headers.CacheControl = "no-store";
        if (Parse(context.Request.Query) is not { } spec)
        {
            return Results.Text("That download link isn't valid.", statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await queries.ExportAsync(context.User, spec, context.RequestAborted);
        if (result.Value is not { } page)
        {
            var status = result.ErrorCode switch
            {
                BrokerErrorCodes.InvalidSession => StatusCodes.Status401Unauthorized,
                AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.ObjectsUnavailable or AdminQueryErrorCodes.QueriesDisabled =>
                    StatusCodes.Status403Forbidden,
                AdminQueryErrorCodes.UnknownQuery => StatusCodes.Status404NotFound,
                BrokerErrorCodes.InvalidRequest or AdminQueryErrorCodes.InvalidQuery => StatusCodes.Status400BadRequest,
                BrokerErrorCodes.Unavailable or BrokerErrorCodes.Busy => StatusCodes.Status503ServiceUnavailable,
                _ => StatusCodes.Status500InternalServerError,
            };
            return Results.Text(ShipText.Describe(result.ErrorCode, result.ErrorMessage), statusCode: status);
        }

        // The broker sends the results in parts, each small enough for one channel message, and the file is written as
        // they arrive. If a later part fails the download is cut off, so the browser reports it rather than keeping half.
        var date = timeProvider.GetUtcNow().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        context.Response.ContentType = "text/csv; charset=utf-8";
        context.Response.Headers.ContentDisposition = new ContentDispositionHeaderValue("attachment") { FileName = $"{FileName(page.Title)}-{date}.csv", FileNameStar = $"{FileName(page.Title)}-{date}.csv" }.ToString();
        var body = context.Response.Body;

        // With a byte order mark, so Excel reads names with accents correctly.
        await body.WriteAsync(Encoding.UTF8.GetPreamble(), context.RequestAborted);
        await body.WriteAsync(Encoding.UTF8.GetBytes(QueryCsv.Header(page.Columns)), context.RequestAborted);
        while (true)
        {
            await body.WriteAsync(Encoding.UTF8.GetBytes(QueryCsv.Lines(page.Columns, page.Rows)), context.RequestAborted);
            if (page.Next is not { } next)
            {
                return Results.Empty;
            }

            var more = await queries.ExportNextAsync(context.User, next, context.RequestAborted);
            if (more.Value is not { } part)
            {
                context.Abort();
                return Results.Empty;
            }

            page = part;
        }
    }

    /// <summary>"Locked-out users" becomes "locked-out-users".</summary>
    private static string FileName(string title)
    {
        var name = new StringBuilder();
        foreach (var c in title)
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                name.Append(char.ToLowerInvariant(c));
            }
            else if (name.Length > 0 && name[^1] != '-')
            {
                name.Append('-');
            }
        }

        var text = name.ToString().Trim('-');
        return text.Length == 0 ? "query" : text[..Math.Min(text.Length, 60)].Trim('-');
    }
}
