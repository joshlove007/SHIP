using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http.Extensions;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Hygiene;

/// <summary>
/// Stale accounts and reports: the broker clients, the stale accounts page's address (its filter lives in the query string,
/// so a list can be linked to and reloaded) and the CSV downloads. Downloads go over HTTP rather than the Blazor connection,
/// and the broker reads everything again as the signed-in admin for each one.
/// </summary>
internal static class HygieneEndpoints
{
    public const string StalePath = "/admin/stale";
    public const string StaleExportPath = "/admin/stale/export";
    public const string ReportsPath = "/admin/reports";
    public const string EnrollmentExportPath = "/admin/reports/enrollment/export";
    public const string UsageExportPath = "/admin/reports/usage/export";

    private static readonly string[] StaleKeys = ["inactive", "never", "expired", "users", "computers", "disabled"];

    public static void AddShipHygiene(this WebApplicationBuilder builder)
    {
        builder.Services.AddScoped<HygieneClient>();
        builder.Services.AddScoped<ReportsClient>();
    }

    public static void MapShipHygiene(this WebApplication app)
    {
        app.MapGet(StaleExportPath, StaleExportAsync).RequireAuthorization();
        app.MapGet(StalePath + "/runs/{id:guid}/export", RunExportAsync).RequireAuthorization();
        app.MapGet(EnrollmentExportPath, EnrollmentExportAsync).RequireAuthorization();
        app.MapGet(UsageExportPath, UsageExportAsync).RequireAuthorization();
    }

    public static string RunPath(Guid id) => $"{StalePath}/runs/{id:D}";

    public static string RunExportUrl(Guid id) => RunPath(id) + "/export";

    public static string EnrollmentExportUrl(Guid? scope) => EnrollmentExportPath + (scope is { } id ? new QueryBuilder { { "scope", id.ToString("D") } }.ToQueryString() : QueryString.Empty);

    public static string UsageExportUrl(int days) => UsageExportPath + new QueryBuilder { { "days", days.ToString(CultureInfo.InvariantCulture) } }.ToQueryString();

    /// <summary>The stale accounts page (or its download, with <paramref name="path"/>) for <paramref name="filter"/>.</summary>
    public static string StaleUrl(StaleFilter filter, string path = StalePath)
    {
        ArgumentNullException.ThrowIfNull(filter);
        var query = new QueryBuilder();
        if (filter.InactiveDays is { } inactive)
        {
            query.Add("inactive", inactive.ToString(CultureInfo.InvariantCulture));
        }

        if (filter.NeverSignedInDays is { } never)
        {
            query.Add("never", never.ToString(CultureInfo.InvariantCulture));
        }

        if (filter.IncludeExpired is { } expired)
        {
            query.Add("expired", expired ? "1" : "0");
        }

        if (!filter.Users)
        {
            query.Add("users", "0");
        }

        if (!filter.Computers)
        {
            query.Add("computers", "0");
        }

        if (filter.IncludeDisabled)
        {
            query.Add("disabled", "1");
        }

        return path + query.ToQueryString();
    }

    /// <summary>The filter an address names, or null when it isn't one <see cref="StaleUrl"/> makes.</summary>
    public static StaleFilter? ParseStale(IQueryCollection query)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.Any(pair => pair.Value.Count != 1 || !StaleKeys.Contains(pair.Key, StringComparer.Ordinal)))
        {
            return null;
        }

        string? Value(string key) => query.TryGetValue(key, out var value) ? value.ToString() : null;
        return TryParseStale(Value("inactive"), Value("never"), Value("expired"), Value("users"), Value("computers"), Value("disabled"), out var filter) ? filter : null;
    }

    /// <summary>Reads the filter's parts as they appear in the address; false when one isn't valid.</summary>
    public static bool TryParseStale(string? inactive, string? never, string? expired, string? users, string? computers, string? disabled, out StaleFilter filter)
    {
        filter = new StaleFilter();
        if (!TryDays(inactive, AdminStaleRequest.MinInactiveDays, out var inactiveDays) || !TryDays(never, AdminStaleRequest.MinNeverSignedInDays, out var neverDays) ||
            !TryFlag(expired, out var expiredFlag) || !TryFlag(users, out var usersFlag) || !TryFlag(computers, out var computersFlag) || !TryFlag(disabled, out var disabledFlag) ||
            (usersFlag == false && computersFlag == false))
        {
            return false;
        }

        filter = new StaleFilter(inactiveDays, neverDays, expiredFlag, usersFlag ?? true, computersFlag ?? true, disabledFlag ?? false);
        return true;

        static bool TryDays(string? value, int min, out int? days)
        {
            days = null;
            if (value is null)
            {
                return true;
            }

            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) || parsed < min || parsed > AdminStaleRequest.MaxDays)
            {
                return false;
            }

            days = parsed;
            return true;
        }

        static bool TryFlag(string? value, out bool? flag)
        {
            flag = value switch { null => null, "1" => true, "0" => false, _ => (bool?)null };
            return value is null or "1" or "0";
        }
    }

    private static async Task<IResult> StaleExportAsync(HttpContext context, HygieneClient hygiene, TimeProvider timeProvider)
    {
        Prepare(context);
        if (ParseStale(context.Request.Query) is not { } filter)
        {
            return Results.Text("That download link isn't valid.", statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await hygiene.StaleAsync(context.User, filter, context.RequestAborted);
        return result.Value is { } value
            ? File(HygieneCsv.Stale(value), $"stale-accounts-{Date(timeProvider)}{(value.Truncated || value.Unreadable > 0 ? "-incomplete" : string.Empty)}.csv")
            : Failed(result.ErrorCode, result.ErrorMessage);
    }

    private static async Task<IResult> RunExportAsync(HttpContext context, Guid id, HygieneClient hygiene)
    {
        Prepare(context);
        var result = await hygiene.RunAsync(context.User, id, context.RequestAborted);
        return result.Value is { } value
            ? File(HygieneCsv.Run(value), $"stale-account-cleanup-{value.Summary.Started.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.csv")
            : Failed(result.ErrorCode, result.ErrorMessage);
    }

    private static async Task<IResult> EnrollmentExportAsync(HttpContext context, ReportsClient reports, TimeProvider timeProvider)
    {
        Prepare(context);
        var query = context.Request.Query;
        Guid? scope = null;
        if (query.Any(pair => pair.Key != "scope" || pair.Value.Count != 1) ||
            (query.TryGetValue("scope", out var text) && !(Guid.TryParseExact(text.ToString(), "D", out var parsed) && parsed != Guid.Empty && (scope = parsed) is not null)))
        {
            return Results.Text("That download link isn't valid.", statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await reports.EnrollmentAsync(context.User, scope, context.RequestAborted);
        return result.Value is { } value
            ? File(HygieneCsv.Enrollment(value), $"enrollment-{Date(timeProvider)}{(value.Truncated ? "-incomplete" : string.Empty)}.csv")
            : Failed(result.ErrorCode, result.ErrorMessage);
    }

    private static async Task<IResult> UsageExportAsync(HttpContext context, ReportsClient reports, TimeProvider timeProvider)
    {
        Prepare(context);
        var query = context.Request.Query;
        if (query.Any(pair => pair.Key != "days" || pair.Value.Count != 1) || !query.TryGetValue("days", out var text) ||
            !int.TryParse(text.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out var days) || days is < 1 or > AdminUsageRequest.MaxDays)
        {
            return Results.Text("That download link isn't valid.", statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await reports.UsageAsync(context.User, days, context.RequestAborted);
        return result.Value is { } value
            ? File(HygieneCsv.Usage(value), $"ship-usage-{Date(timeProvider)}{(value.Truncated ? "-incomplete" : string.Empty)}.csv")
            : Failed(result.ErrorCode, result.ErrorMessage);
    }

    private static void Prepare(HttpContext context)
    {
        // The answer is plain text either way; the not-found page would hide why.
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        // What an admin may see depends on who is signed in, so the browser must never keep a copy.
        context.Response.Headers.CacheControl = "no-store";
    }

    // With a byte order mark, so Excel reads names with accents correctly.
    private static IResult File(string csv, string name) =>
        Results.File(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(csv)).ToArray(), "text/csv; charset=utf-8", name);

    private static IResult Failed(string? code, string? message)
    {
        var status = code switch
        {
            BrokerErrorCodes.InvalidSession => StatusCodes.Status401Unauthorized,
            AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.OutsideAllowedNetworks or AdminErrorCodes.ObjectsUnavailable
                or AdminReportErrorCodes.ReportsDisabled or AdminReportErrorCodes.UsageUnavailable => StatusCodes.Status403Forbidden,
            AdminHygieneErrorCodes.RunNotFound or AdminReportErrorCodes.ScopeNotFound => StatusCodes.Status404NotFound,
            BrokerErrorCodes.InvalidRequest => StatusCodes.Status400BadRequest,
            BrokerErrorCodes.Unavailable or BrokerErrorCodes.Busy or AdminHygieneErrorCodes.StoreUnavailable => StatusCodes.Status503ServiceUnavailable,
            _ => StatusCodes.Status500InternalServerError,
        };
        return Results.Text(ShipText.Describe(code, message), statusCode: status);
    }

    private static string Date(TimeProvider timeProvider) => timeProvider.GetUtcNow().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
}
