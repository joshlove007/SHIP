using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Net.Http.Headers;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;
using Ship.Portal.Hosting;

namespace Ship.Portal.Queries;

/// <summary>
/// Saved queries and bulk actions: the broker client, and query results as a CSV download. Downloads go over HTTP rather
/// than the Blazor connection, and the broker runs the query again as the signed-in admin for each one.
/// </summary>
internal static class QueryEndpoints
{
    public const string ExportPath = "/admin/queries/export";

    private const string ParameterPrefix = "p.";
    private const int MaxLinkLength = 64;

    public static void AddShipQueries(this WebApplicationBuilder builder)
    {
        builder.Services.AddScoped<QueriesClient>();
        builder.Services.AddSingleton<QueryExportLinks>();
    }

    public static void MapShipQueries(this WebApplication app) => app.MapShipDownload(ExportPath, ExportAsync);

    /// <summary>
    /// The download link for a built-in or saved query's results. A builder definition gets one from
    /// <see cref="QueryExportLinks"/> instead, since it can be longer than a URL may be.
    /// </summary>
    public static string ExportUrl(QuerySpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (spec.Custom is not null)
        {
            throw new ArgumentException("A builder definition's link comes from QueryExportLinks.", nameof(spec));
        }

        var query = new QueryBuilder { { "query", spec.Query ?? string.Empty } };
        foreach (var (name, value) in spec.Parameters ?? new Dictionary<string, string>())
        {
            query.Add(ParameterPrefix + name, value);
        }

        return ExportPath + query.ToQueryString();
    }

    /// <summary>The download link for a builder definition kept in <see cref="QueryExportLinks"/>.</summary>
    public static string LinkUrl(string token) => ExportPath + new QueryBuilder { { "link", token } }.ToQueryString();

    /// <summary>
    /// The query a download link names (or the token of one kept in <see cref="QueryExportLinks"/>), or nulls when it isn't a
    /// link <see cref="ExportUrl"/> or <see cref="LinkUrl"/> makes.
    /// </summary>
    public static (QuerySpec? Spec, string? Link) Parse(IQueryCollection query)
    {
        ArgumentNullException.ThrowIfNull(query);
        var parameters = query.Where(pair => pair.Key.StartsWith(ParameterPrefix, StringComparison.Ordinal)).ToList();
        if (query.Any(pair => pair.Value.Count != 1) || parameters.Count > AdminQueryRunRequest.MaxParameters ||
            query.Keys.Any(key => key is not ("query" or "link") && !key.StartsWith(ParameterPrefix, StringComparison.Ordinal)))
        {
            return (null, null);
        }

        if (query.TryGetValue("link", out var link))
        {
            return !query.ContainsKey("query") && parameters.Count == 0 && link.ToString() is { Length: > 0 and <= MaxLinkLength } token
                ? (null, token)
                : (null, null);
        }

        return query.TryGetValue("query", out var id) && id.ToString() is { Length: > 0 and <= 64 } name
            ? (QuerySpec.BuiltIn(name, parameters.ToDictionary(pair => pair.Key[ParameterPrefix.Length..], pair => pair.Value.ToString(), StringComparer.Ordinal)), null)
            : (null, null);
    }

    private static async Task<IResult> ExportAsync(HttpContext context, QueriesClient queries, QueryExportLinks links, TimeProvider timeProvider)
    {
        // The answer is plain text either way; the not-found page would hide why.
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        // Who may see which results depends on who is signed in, so the browser must never keep a copy.
        context.Response.Headers.CacheControl = "no-store";
        var (spec, link) = Parse(context.Request.Query);
        if (link is not null)
        {
            if (links.Find(context.User, link) is not { } definition)
            {
                return Results.Text("That download link has expired, or it was made for someone else. Run the query again and download it from there.",
                    statusCode: StatusCodes.Status404NotFound);
            }

            spec = QuerySpec.Builder(definition);
        }

        if (spec is null)
        {
            return Results.Text("That download link isn't valid.", statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await queries.ExportAsync(context.User, spec, context.RequestAborted);
        if (result.Value is not { } page)
        {
            var status = result.ErrorCode switch
            {
                BrokerErrorCodes.InvalidSession => StatusCodes.Status401Unauthorized,
                AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.ObjectsUnavailable or AdminQueryErrorCodes.QueriesDisabled or AdminErrorCodes.OutsideAllowedNetworks =>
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
        // More objects matched than the broker looks at, or some couldn't be read: the file's name says it's incomplete, as
        // the page does.
        var name = $"{FileName(page.Title)}-{date}{(page.Truncated || page.Unreadable > 0 ? "-incomplete" : string.Empty)}.csv";
        context.Response.Headers.ContentDisposition = new ContentDispositionHeaderValue("attachment") { FileName = name, FileNameStar = name }.ToString();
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
