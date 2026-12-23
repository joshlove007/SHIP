using System.Buffers.Text;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Net.Http.Headers;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;
using Ship.Portal.Hosting;

namespace Ship.Portal.ImportExport;

/// <summary>
/// Export downloads over HTTP rather than the Blazor connection. What to export (a list or query, the attributes and the
/// format) can be longer than a URL may be, so the link carries a random token kept in <see cref="ExportLinks"/> for the
/// admin it was made for; the broker reads everything again as whoever downloads it.
/// </summary>
internal static class ImportExportEndpoints
{
    public const string ExportPath = "/admin/export";

    private const int MaxTokenLength = 64;

    public static void AddShipImportExport(this WebApplicationBuilder builder)
    {
        builder.Services.AddScoped<ImportExportClient>();
        builder.Services.AddSingleton<ExportLinks>();
    }

    public static void MapShipImportExport(this WebApplication app) => app.MapShipDownload(ExportPath, ExportAsync);

    public static string LinkUrl(string token) => ExportPath + new QueryBuilder { { "link", token } }.ToQueryString();

    private static async Task<IResult> ExportAsync(HttpContext context, ImportExportClient calls, ExportLinks links, TimeProvider timeProvider)
    {
        // The answer is plain text either way; the not-found page would hide why.
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        // Who may see which values depends on who is signed in, so the browser must never keep a copy.
        context.Response.Headers.CacheControl = "no-store";
        if (context.Request.Query.Count != 1 || !context.Request.Query.TryGetValue("link", out var link) || link.Count != 1 ||
            link.ToString() is not { Length: > 0 and <= MaxTokenLength } token)
        {
            return Results.Text("That download link isn't valid.", statusCode: StatusCodes.Status400BadRequest);
        }

        if (links.Find(context.User, token) is not { } spec)
        {
            return Results.Text("That download link has expired, or it was made for someone else. Export again from the list.", statusCode: StatusCodes.Status404NotFound);
        }

        var result = await calls.ExportAsync(context.User, spec, context.RequestAborted);
        if (result.Value is not { } page)
        {
            var status = result.ErrorCode switch
            {
                BrokerErrorCodes.InvalidSession => StatusCodes.Status401Unauthorized,
                AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.ObjectsUnavailable or AdminErrorCodes.OutsideAllowedNetworks or
                    AdminImportExportErrorCodes.Disabled or AdminImportExportErrorCodes.KindNotAllowed or AdminImportExportErrorCodes.AttributeRefused or
                    AdminQueryErrorCodes.QueriesDisabled => StatusCodes.Status403Forbidden,
                AdminQueryErrorCodes.UnknownQuery => StatusCodes.Status404NotFound,
                BrokerErrorCodes.InvalidRequest or AdminQueryErrorCodes.InvalidQuery => StatusCodes.Status400BadRequest,
                BrokerErrorCodes.Unavailable or BrokerErrorCodes.Busy => StatusCodes.Status503ServiceUnavailable,
                _ => StatusCodes.Status500InternalServerError,
            };
            return Results.Text(ShipText.Describe(result.ErrorCode, result.ErrorMessage), statusCode: status);
        }

        var now = timeProvider.GetUtcNow();
        var ldif = spec.Format == AdminExportFormat.Ldif;
        var incomplete = page.Truncated || page.LeftOut > 0 || page.Partial;
        var name = $"{FileName(page.Title)}-{now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}{(incomplete ? "-incomplete" : string.Empty)}.{(ldif ? "ldif" : "csv")}";
        context.Response.ContentType = ldif ? "text/plain; charset=us-ascii" : "text/csv; charset=utf-8";
        context.Response.Headers.ContentDisposition = new ContentDispositionHeaderValue("attachment") { FileName = name, FileNameStar = name }.ToString();
        var body = context.Response.Body;
        if (ldif)
        {
            await body.WriteAsync(Encoding.ASCII.GetBytes(ExportFiles.LdifHeader(page.Title, now, incomplete)), context.RequestAborted);
        }
        else
        {
            // With a byte order mark, so Excel reads names with accents correctly.
            await body.WriteAsync(Encoding.UTF8.GetPreamble(), context.RequestAborted);
            await body.WriteAsync(Encoding.UTF8.GetBytes(ExportFiles.CsvHeader(page.Attributes)), context.RequestAborted);
        }

        // The broker sends the export in parts, each small enough for one channel message, and the file is written as they
        // arrive. If a later part fails the download is cut off, so the browser reports it rather than keeping half.
        while (true)
        {
            var text = ldif ? ExportFiles.LdifRecords(page.Attributes, page.Rows) : ExportFiles.CsvRows(page.Rows);
            await body.WriteAsync((ldif ? Encoding.ASCII : Encoding.UTF8).GetBytes(text), context.RequestAborted);
            if (page.Next is not { } next)
            {
                return Results.Empty;
            }

            var more = await calls.ExportNextAsync(context.User, next, context.RequestAborted);
            if (more.Value is not { } part)
            {
                context.Abort();
                return Results.Empty;
            }

            page = part;
        }
    }

    /// <summary>"Users matching ann" becomes "users-matching-ann".</summary>
    internal static string FileName(string title)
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
        return text.Length == 0 ? "export" : text[..Math.Min(text.Length, 60)].Trim('-');
    }
}

/// <summary>
/// Export download links: what to export, kept for the admin it was made for (by SID) for <see cref="Lifetime"/>, behind a
/// random token. At most <see cref="MaxLinks"/> are kept; a new one ends the oldest.
/// </summary>
internal sealed class ExportLinks(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    public const int MaxLinks = 1000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Link> _links = new(StringComparer.Ordinal);

    public string UrlFor(ClaimsPrincipal user, ExportSpec spec)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(spec);
        var owner = Owner(user) ?? string.Empty;
        var now = timeProvider.GetUtcNow();
        var token = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        lock (_gate)
        {
            RemoveExpired(now);
            foreach (var oldest in _links.OrderBy(pair => pair.Value.Expires).Take(Math.Max(0, _links.Count - (MaxLinks - 1))).Select(pair => pair.Key).ToList())
            {
                _links.Remove(oldest);
            }

            _links[token] = new Link(owner, spec, now + Lifetime);
        }

        return ImportExportEndpoints.LinkUrl(token);
    }

    public ExportSpec? Find(ClaimsPrincipal user, string token)
    {
        ArgumentNullException.ThrowIfNull(user);
        lock (_gate)
        {
            RemoveExpired(timeProvider.GetUtcNow());
            return Owner(user) is { } owner && _links.TryGetValue(token, out var link) && link.Owner == owner ? link.Spec : null;
        }
    }

    private static string? Owner(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.PrimarySid) is { Length: > 0 } sid ? sid.ToUpperInvariant() : null;

    private void RemoveExpired(DateTimeOffset now)
    {
        foreach (var expired in _links.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToList())
        {
            _links.Remove(expired);
        }
    }

    private sealed record Link(string Owner, ExportSpec Spec, DateTimeOffset Expires);
}
