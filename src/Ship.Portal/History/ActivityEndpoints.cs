using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http.Extensions;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;
using Ship.Portal.Hosting;

namespace Ship.Portal.History;

/// <summary>
/// Attribute history and SHIP's activity log: the broker client, the Activity page's address (its filters live in the query
/// string, so a search can be linked to and reloaded), and the activity as a CSV download. The download goes over HTTP rather
/// than the Blazor connection, and the broker reads its log again as the signed-in admin for each one.
/// </summary>
internal static class ActivityEndpoints
{
    public const string PagePath = "/admin/activity";
    public const string ExportPath = "/admin/activity/export";

    private static readonly string[] Keys = ["from", "to", "feature", "outcome", "actor", "object", "text", "page"];

    public static void AddShipHistory(this WebApplicationBuilder builder) => builder.Services.AddScoped<HistoryClient>();

    public static void MapShipHistory(this WebApplication app) => app.MapShipDownload(ExportPath, ExportAsync);

    /// <summary>The Activity page (or its download, with <paramref name="path"/>) for <paramref name="filter"/>.</summary>
    public static string Url(ActivityFilter filter, int page = 0, string path = PagePath)
    {
        ArgumentNullException.ThrowIfNull(filter);
        var query = new QueryBuilder();
        Add(query, "from", filter.From?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        Add(query, "to", filter.To?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        Add(query, "feature", filter.Feature);
        Add(query, "outcome", filter.Outcome?.ToString().ToLowerInvariant());
        Add(query, "actor", filter.Actor);
        Add(query, "object", filter.Target?.ToString("D"));
        Add(query, "text", filter.Text);
        Add(query, "page", page > 0 ? page.ToString(CultureInfo.InvariantCulture) : null);
        return path + query.ToQueryString();

        static void Add(QueryBuilder query, string key, string? value)
        {
            if (!string.IsNullOrEmpty(value))
            {
                query.Add(key, value);
            }
        }
    }

    /// <summary>The filter an address names, or null when it isn't one <see cref="Url"/> makes.</summary>
    public static ActivityFilter? Parse(IQueryCollection query)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.Any(pair => pair.Value.Count != 1 || !Keys.Contains(pair.Key, StringComparer.Ordinal)))
        {
            return null;
        }

        string? Value(string key) => query.TryGetValue(key, out var value) && value.ToString() is { Length: > 0 } text ? text : null;
        return TryParse(Value("from"), Value("to"), Value("feature"), Value("outcome"), Value("actor"), Value("object"), Value("text"), out var filter) ? filter : null;
    }

    /// <summary>Reads the filter's parts as they appear in the address; false when one isn't valid.</summary>
    public static bool TryParse(string? from, string? to, string? feature, string? outcome, string? actor, string? target, string? text, out ActivityFilter filter)
    {
        filter = new ActivityFilter();
        if (!TryDay(from, out var fromDay) || !TryDay(to, out var toDay) || (feature is not null && AdminActivityFeatures.Find(feature) is null) ||
            actor?.Length > AdminActivityRequest.MaxTextLength || text?.Length > AdminActivityRequest.MaxTextLength)
        {
            return false;
        }

        AdminActivityOutcome? outcomeValue = null;
        if (outcome is not null)
        {
            if (!Enum.GetValues<AdminActivityOutcome>().Any(value => string.Equals(value.ToString(), outcome, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            outcomeValue = Enum.Parse<AdminActivityOutcome>(outcome, ignoreCase: true);
        }

        Guid? targetId = null;
        if (target is not null)
        {
            if (!Guid.TryParseExact(target, "D", out var id) || id == Guid.Empty)
            {
                return false;
            }

            targetId = id;
        }

        filter = new ActivityFilter(fromDay, toDay, feature, outcomeValue, actor, targetId, text);
        return true;

        static bool TryDay(string? value, out DateOnly? day)
        {
            day = null;
            if (value is null)
            {
                return true;
            }

            // A sane range, so turning the day into a time (and the day after) never overflows.
            if (!DateOnly.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed) || parsed.Year is < 1900 or > 9998)
            {
                return false;
            }

            day = parsed;
            return true;
        }
    }

    private static async Task<IResult> ExportAsync(HttpContext context, HistoryClient history, TimeProvider timeProvider)
    {
        // The answer is plain text either way; the not-found page would hide why.
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        // What the log holds is for admins only, so the browser must never keep a copy.
        context.Response.Headers.CacheControl = "no-store";
        if (Parse(context.Request.Query) is not { } filter)
        {
            return Results.Text("That download link isn't valid.", statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await history.ExportAsync(context.User, filter, context.RequestAborted);
        if (result.Value is not { } value)
        {
            var status = result.ErrorCode switch
            {
                BrokerErrorCodes.InvalidSession => StatusCodes.Status401Unauthorized,
                AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.OutsideAllowedNetworks or AdminHistoryErrorCodes.ActivityDisabled or AdminHistoryErrorCodes.ActivityUnavailable =>
                    StatusCodes.Status403Forbidden,
                AdminErrorCodes.NotFound => StatusCodes.Status404NotFound,
                BrokerErrorCodes.InvalidRequest or AdminHistoryErrorCodes.InvalidFilter => StatusCodes.Status400BadRequest,
                BrokerErrorCodes.Unavailable or BrokerErrorCodes.Busy or AdminHistoryErrorCodes.LogUnreadable => StatusCodes.Status503ServiceUnavailable,
                _ => StatusCodes.Status500InternalServerError,
            };
            return Results.Text(ShipText.Describe(result.ErrorCode, result.ErrorMessage), statusCode: status);
        }

        // With a byte order mark, so Excel reads names with accents correctly.
        var bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(ActivityCsv.Write(value))).ToArray();
        var date = timeProvider.GetUtcNow().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return Results.File(bytes, "text/csv; charset=utf-8", $"ship-activity-{date}.csv");
    }
}
