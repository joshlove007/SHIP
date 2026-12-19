using Microsoft.AspNetCore.Diagnostics;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Metrics;

/// <summary>Prometheus metrics at <c>/metrics</c> (<see cref="MetricsOptions"/>).</summary>
internal static partial class MetricsEndpoints
{
    public const string Path = "/metrics";

    /// <summary>Refused requests are logged (event 8312) at most this often.</summary>
    private static readonly TimeSpan ReportRefusalsEvery = TimeSpan.FromMinutes(1);

    private static long s_lastRefusalReport;

    public static void AddShipMetrics(this WebApplicationBuilder builder)
    {
        var options = new MetricsOptions();
        builder.Configuration.GetSection(MetricsOptions.SectionName).Bind(options);
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<PortalMetrics>();
        builder.Services.AddSingleton<BrokerCountersCache>();
        builder.Services.AddSingleton(services => MetricsAccess.Create(options, services.GetRequiredService<ILoggerFactory>().CreateLogger<MetricsAccess>()));
    }

    /// <summary>Maps <c>/metrics</c> only when it's turned on and protected; otherwise it doesn't exist.</summary>
    public static void MapShipMetrics(this WebApplication app)
    {
        if (!app.Services.GetRequiredService<MetricsAccess>().IsOn)
        {
            return;
        }

        app.MapGet(Path, async (HttpContext context, MetricsAccess access, PortalMetrics metrics, BrokerHub hub, SessionActivity sessions,
            BrokerCountersCache counters, TimeProvider time, ILoggerFactory loggers) =>
        {
            // Answers for Prometheus, not a browser: never the website's error pages.
            if (context.Features.Get<IStatusCodePagesFeature>() is { } statusCodePages)
            {
                statusCodePages.Enabled = false;
            }

            context.Response.Headers.CacheControl = "no-store";
            var decision = access.Check(context);
            if (decision != MetricsDecision.Allowed)
            {
                ReportRefusal(loggers, time, context, decision);
                if (decision == MetricsDecision.Unauthorized)
                {
                    context.Response.Headers.WWWAuthenticate = "Bearer";
                    return Results.Text("A bearer token is needed.\n", statusCode: StatusCodes.Status401Unauthorized);
                }

                return Results.Text("Not allowed from here.\n", statusCode: StatusCodes.Status403Forbidden);
            }

            var broker = await counters.GetAsync(context.RequestAborted);
            var text = metrics.Render(hub.Status.IsConnected, sessions.ActiveCount, broker);
            return Results.Text(text, "text/plain; version=0.0.4; charset=utf-8");
        }).ExcludeFromDescription();
    }

    private static void ReportRefusal(ILoggerFactory loggers, TimeProvider time, HttpContext context, MetricsDecision decision)
    {
        var now = time.GetUtcNow().UtcTicks;
        var last = Interlocked.Read(ref s_lastRefusalReport);
        if (now - last < ReportRefusalsEvery.Ticks || Interlocked.CompareExchange(ref s_lastRefusalReport, now, last) != last)
        {
            return;
        }

        var peer = context.Features.Get<Hosting.ImmediatePeer>()?.Address ?? context.Connection.RemoteIpAddress;
        LogRefused(loggers.CreateLogger(typeof(MetricsEndpoints)), peer?.ToString() ?? "unknown",
            decision == MetricsDecision.Unauthorized ? "no bearer token, or the wrong one" : "not from an allowed network, or through a proxy");
    }

    [LoggerMessage(EventId = 8312, Level = LogLevel.Warning, Message = "A request for /metrics was refused from {Peer}: {Reason}. Further refusals within a minute aren't logged.")]
    private static partial void LogRefused(ILogger logger, string peer, string reason);
}
