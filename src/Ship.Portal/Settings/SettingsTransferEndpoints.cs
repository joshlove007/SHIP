using System.Globalization;
using Microsoft.AspNetCore.Diagnostics;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;
using Ship.Portal.Hosting;

namespace Ship.Portal.Settings;

/// <summary>The settings file download. The broker checks the admin, as for opening Settings.</summary>
internal static class SettingsTransferEndpoints
{
    public const string ExportPath = "/settings/export";

    public static void MapShipSettingsExport(this WebApplication app) => app.MapShipDownload(ExportPath, ExportAsync);

    private static async Task<IResult> ExportAsync(HttpContext context, SettingsClient settings, TimeProvider time)
    {
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        context.Response.Headers.CacheControl = "no-store";
        var result = await settings.GetAsync(context.User, null, context.RequestAborted);
        if (result.Value is not { } overview)
        {
            var status = result.ErrorCode switch
            {
                BrokerErrorCodes.InvalidSession => StatusCodes.Status401Unauthorized,
                AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.OutsideAllowedNetworks => StatusCodes.Status403Forbidden,
                BrokerErrorCodes.Unavailable or BrokerErrorCodes.Busy => StatusCodes.Status503ServiceUnavailable,
                _ => StatusCodes.Status500InternalServerError,
            };
            return Results.Text(ShipText.Describe(result.ErrorCode, result.ErrorMessage), statusCode: status);
        }

        var now = time.GetUtcNow();
        var date = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return Results.File(SettingsTransfer.Export(overview, now), "application/json", $"ship-settings-{date}.json");
    }
}
