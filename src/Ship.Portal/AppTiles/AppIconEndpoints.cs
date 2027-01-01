using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http.Features;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.AppTiles;

/// <summary>
/// App tile icons over HTTP (images are far over a Blazor connection's 32 KB messages): served to signed-in users from the
/// portal's data folder, uploaded by admins from Settings. Icons are served as images only: with their checked content type,
/// <c>nosniff</c>, and a CSP that sandboxes them and allows nothing to load, so even an SVG opened on its own can't run
/// anything on SHIP's origin.
/// </summary>
internal static partial class AppIconEndpoints
{
    public const string IconPathPrefix = "/app-icons/";
    public const string UploadPath = "/settings/app-icons";
    public const string IconField = "icon";

    private const int MaxUploadBytes = AppIconImage.MaxBytes + (16 * 1024);

    public static string IconPath(string id) => IconPathPrefix + id;

    public static void AddShipAppTiles(this WebApplicationBuilder builder, string dataPath)
    {
        builder.Services.AddSingleton<AppTilesClient>();
        builder.Services.AddSingleton(new AppIconStore(dataPath));
        builder.Services.AddSingleton<FaviconFetcher>();
        builder.Services.AddScoped<AppIconService>();
    }

    public static void MapShipAppTiles(this WebApplication app)
    {
        app.MapGet(IconPathPrefix + "{id}", GetIcon).RequireAuthorization();

        // The form is read with tight limits before the antiforgery check, so that's done by hand.
        app.MapPost(UploadPath, UploadAsync).DisableAntiforgery();
    }

    private static IResult GetIcon(HttpContext context, string id, AppIconStore store)
    {
        // A missing icon (a tile edited by hand) shows the first letter instead, so a bare 404 is enough.
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        if (store.Read(id) is not { } icon)
        {
            return Results.NotFound();
        }

        var headers = context.Response.Headers;
        headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
        headers.XContentTypeOptions = "nosniff";
        // The name is the content's hash, so it never changes.
        headers.CacheControl = "private, max-age=31536000, immutable";
        return Results.File(icon.Bytes, icon.ContentType);
    }

    private static async Task<IResult> UploadAsync(
        HttpContext context, IAntiforgery antiforgery, AdminClient admin, AppIconStore store, ILogger<AppIconStore> logger)
    {
        var account = context.User.Identity?.Name ?? "someone";
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return Answer(StatusCodes.Status401Unauthorized, "Your session has ended. Sign in again.");
        }

        if (context.Request.ContentLength > MaxUploadBytes || !context.Request.HasFormContentType)
        {
            return Answer(StatusCodes.Status400BadRequest, TooLarge);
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
            return Answer(StatusCodes.Status400BadRequest, TooLarge);
        }

        if (!await antiforgery.IsRequestValidAsync(context))
        {
            return Answer(StatusCodes.Status400BadRequest, "This page has expired. Reload it and try again.");
        }

        var (allowed, errorCode) = await admin.AuthorizeChangeAsync(context.User, context.RequestAborted);
        if (!allowed)
        {
            LogUploadRefused(logger, account, "not allowed: " + (errorCode ?? "unknown"));
            return Answer(StatusOf(errorCode), Refusal(errorCode));
        }

        if (form.Files[IconField] is not { } file || file.Length > AppIconImage.MaxBytes)
        {
            return Answer(StatusCodes.Status400BadRequest, TooLarge);
        }

        using var buffer = new MemoryStream((int)file.Length);
        await file.CopyToAsync(buffer, context.RequestAborted);
        var (id, problem) = store.Save(buffer.ToArray());
        if (id is null)
        {
            LogUploadRefused(logger, account, problem ?? "not an image");
            return Answer(StatusCodes.Status400BadRequest, problem ?? "Choose a PNG or SVG image.");
        }

        LogUploaded(logger, id, account);
        return Results.Json(new { message = "The icon was uploaded. Save to keep it.", id });
    }

    private static string TooLarge => $"Choose an image of at most {AppIconImage.MaxBytes / 1024} KB.";

    /// <summary>What to tell an admin the broker didn't let change settings, by its error code.</summary>
    public static string Refusal(string? errorCode) => errorCode switch
    {
        BrokerErrorCodes.InvalidSession => "Your session has ended. Sign in again.",
        AdminErrorCodes.ReauthenticationRequired => "Changing settings needs a recent sign-in. Sign in again to continue.",
        BrokerErrorCodes.Unavailable => "SHIP can't reach the domain controller to check your access. Try again shortly.",
        AdminErrorCodes.OutsideAllowedNetworks => Components.Common.ShipText.OutsideAllowedNetworks,
        Embedding.FrameGuard.Refused => Embedding.FrameGuard.RefusedMessage,
        Embedding.FrameGuard.HostLost => Embedding.FrameGuard.HostLostMessage,
        AdminErrorCodes.NotAdmin => "Only SHIP admins can change app tiles.",
        _ => Components.Common.ShipText.Describe(errorCode, "Only SHIP admins can change app tiles."),
    };

    private static int StatusOf(string? errorCode) => errorCode switch
    {
        BrokerErrorCodes.InvalidSession => StatusCodes.Status401Unauthorized,
        BrokerErrorCodes.Unavailable => StatusCodes.Status503ServiceUnavailable,
        _ => StatusCodes.Status403Forbidden,
    };

    private static IResult Answer(int status, string message) => Results.Json(new { message }, statusCode: status);

    [LoggerMessage(EventId = 8210, Level = LogLevel.Information, Message = "App icon {Icon} uploaded for an app tile by {Account}.")]
    private static partial void LogUploaded(ILogger logger, string icon, string account);

    [LoggerMessage(EventId = 8211, Level = LogLevel.Warning, Message = "App icon upload refused for {Account}: {Reason}.")]
    private static partial void LogUploadRefused(ILogger logger, string account, string reason);
}
