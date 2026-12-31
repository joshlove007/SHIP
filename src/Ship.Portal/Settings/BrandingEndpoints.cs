using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Settings;

/// <summary>
/// The logo: served to everyone (the sign-in page shows it), uploaded by admins. The upload goes over HTTP because images
/// are far over the 32 KB limit of a Blazor connection's messages.
/// </summary>
internal static class BrandingEndpoints
{
    public const string LogoPath = "/branding/logo";
    public const string UploadPath = "/settings/branding/logo";
    public const string LogoField = "logo";

    private const int MaxUploadBytes = PortalBranding.MaxLogoBytes + (16 * 1024);

    public static void AddShipSettings(this WebApplicationBuilder builder, string dataPath)
    {
        builder.Services.AddScoped<SettingsClient>();
        builder.Services.AddScoped<SetupClient>();
        builder.Services.AddSingleton(new BrandingStore(dataPath));
        builder.Services.AddSingleton(new ShipModeStore(dataPath));
        builder.Services.AddScoped<Apps.AppConnector>();
        builder.Services.AddScoped<Apps.QuickGroups>();
        builder.Services.AddSingleton<PwmImportPreviews>();
        builder.Services.AddScoped<PwmImportService>();
    }

    public static void MapShipBranding(this WebApplication app)
    {
        app.MapGet(LogoPath, (HttpContext context, BrandingStore branding) =>
        {
            if (branding.ReadLogo() is not { } logo)
            {
                return Results.NotFound();
            }

            // The URL carries the version, so a new logo gets a new URL.
            context.Response.Headers.CacheControl = "public, max-age=86400";
            return Results.File(logo.Bytes, logo.ContentType);
        });

        // The form is read with tight limits before the antiforgery check, so that's done by hand.
        app.MapPost(UploadPath, UploadLogoAsync).DisableAntiforgery();
    }

    private static async Task<IResult> UploadLogoAsync(HttpContext context, IAntiforgery antiforgery, AdminClient admin, BrandingStore branding)
    {
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return Answer(StatusCodes.Status401Unauthorized, "Your session has ended. Sign in again.");
        }

        if (context.Request.ContentLength > MaxUploadBytes || !context.Request.HasFormContentType)
        {
            return Answer(StatusCodes.Status400BadRequest, $"Choose an image of at most {PortalBranding.MaxLogoBytes / 1024} KB.");
        }

        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } bodyLimit)
        {
            bodyLimit.MaxRequestBodySize = MaxUploadBytes;
        }

        context.Features.Set<IFormFeature>(new FormFeature(context.Request, new FormOptions
        {
            MemoryBufferThreshold = MaxUploadBytes,
            MultipartBodyLengthLimit = MaxUploadBytes,
            ValueCountLimit = 4,
        }));
        IFormCollection form;
        try
        {
            form = await context.Request.ReadFormAsync(context.RequestAborted);
        }
        catch (Exception ex) when (ex is InvalidDataException or BadHttpRequestException)
        {
            return Answer(StatusCodes.Status400BadRequest, $"Choose an image of at most {PortalBranding.MaxLogoBytes / 1024} KB.");
        }

        if (!await antiforgery.IsRequestValidAsync(context))
        {
            return Answer(StatusCodes.Status400BadRequest, "This page has expired. Reload it and try again.");
        }

        var (allowed, errorCode) = await admin.AuthorizeChangeAsync(context.User, context.RequestAborted);
        if (!allowed)
        {
            return errorCode switch
            {
                BrokerErrorCodes.InvalidSession => Answer(StatusCodes.Status401Unauthorized, "Your session has ended. Sign in again."),
                AdminErrorCodes.ReauthenticationRequired => Answer(StatusCodes.Status403Forbidden, "Changing settings needs a recent sign-in. Sign in again to continue."),
                BrokerErrorCodes.Unavailable => Answer(StatusCodes.Status503ServiceUnavailable, "SHIP can't reach the domain controller to check your access. Try again shortly."),
            AdminErrorCodes.OutsideAllowedNetworks => Answer(StatusCodes.Status403Forbidden, Components.Common.ShipText.OutsideAllowedNetworks),
                _ => Answer(StatusCodes.Status403Forbidden, "Only SHIP admins can change the logo."),
            };
        }

        if (form.Files[LogoField] is not { } file || file.Length > PortalBranding.MaxLogoBytes)
        {
            return Answer(StatusCodes.Status400BadRequest, $"Choose an image of at most {PortalBranding.MaxLogoBytes / 1024} KB.");
        }

        using var buffer = new MemoryStream((int)file.Length);
        await file.CopyToAsync(buffer, context.RequestAborted);
        return branding.SaveLogo(buffer.ToArray()) is { } problem
            ? Answer(StatusCodes.Status400BadRequest, problem)
            : Results.Json(new { message = "The new logo was saved." });
    }

    private static IResult Answer(int status, string message) => Results.Json(new { message }, statusCode: status);
}
