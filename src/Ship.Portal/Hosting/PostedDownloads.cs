using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Diagnostics;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Hosting;

/// <summary>
/// Admin downloads (CSV and LDIF files) are form posts with antiforgery, never GETs: another page can make a signed-in
/// admin's browser GET any SHIP address (an image, a frame, prefetch; Dock §12.3), and a download makes the broker work and
/// is often audited. Nothing answers a GET of a download's address, so it does nothing. The pages post with
/// <c>DownloadButton</c> (or <c>ship.download</c> for a link made when it's asked for).
/// </summary>
internal static class PostedDownloads
{
    public static RouteHandlerBuilder MapShipDownload(this IEndpointRouteBuilder app, string pattern, Delegate handler) =>
        app.MapPost(pattern, handler)
            .AddEndpointFilter(async (context, next) =>
            {
                var http = context.HttpContext;
                // No form fields are bound, so the antiforgery check (which normally fails form binding) is done by hand.
                if (!await http.RequestServices.GetRequiredService<IAntiforgery>().IsRequestValidAsync(http))
                {
                    // The answer is plain text; the not-found page would hide why.
                    if (http.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
                    {
                        statusPages.Enabled = false;
                    }

                    http.Response.Headers.CacheControl = "no-store";
                    return Results.Text(ShipText.PageExpired, statusCode: StatusCodes.Status400BadRequest);
                }

                return await next(context);
            })
            .DisableAntiforgery()
            .RequireAuthorization();
}
