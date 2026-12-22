using Microsoft.AspNetCore.Diagnostics;
using Ship.Portal.Broker;

namespace Ship.Portal.Hosting;

/// <summary>
/// <c>/healthz</c> says the portal process is alive (Docker's HEALTHCHECK uses it); <c>/healthz/ready</c> also says whether
/// it can do its work: a broker is connected, or direct LDAP mode serves it (the same as the <c>ship_broker_connected</c>
/// metric). Both are anonymous, cheap and say nothing more than that.
/// </summary>
internal static class HealthEndpoints
{
    public const string LivePath = "/healthz";
    public const string ReadyPath = "/healthz/ready";
    public const string Ready = "ready";
    public const string NotReady = "not ready: broker not connected";

    public static void MapShipHealth(this WebApplication app)
    {
        app.MapHealthChecks(LivePath);
        app.MapGet(ReadyPath, (HttpContext context, BrokerHub hub) =>
        {
            // Answers for monitors, not a browser: never the website's error pages.
            if (context.Features.Get<IStatusCodePagesFeature>() is { } statusCodePages)
            {
                statusCodePages.Enabled = false;
            }

            context.Response.Headers.CacheControl = "no-store";
            return hub.Status.IsConnected
                ? Results.Text(Ready, "text/plain; charset=utf-8")
                : Results.Text(NotReady, "text/plain; charset=utf-8", statusCode: StatusCodes.Status503ServiceUnavailable);
        }).ExcludeFromDescription();
    }
}
