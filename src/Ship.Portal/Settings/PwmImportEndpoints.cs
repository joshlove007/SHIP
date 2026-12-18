using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;
using Ship.Channel;

namespace Ship.Portal.Settings;

/// <summary>
/// The PWM configuration upload. It goes over HTTP because the file is far over the 32 KB limit of a Blazor connection's
/// messages. The portal only passes the file on: the broker reads it, and checks the admin and the recent sign-in.
/// </summary>
internal static class PwmImportEndpoints
{
    public const string UploadPath = "/settings/import/pwm";
    public const string FileField = "configuration";

    private const int MaxUploadBytes = PwmImportRequest.MaxBytes + (16 * 1024);

    public static void MapShipPwmImport(this WebApplication app) =>
        // The form is read with tight limits before the antiforgery check, so that's done by hand.
        app.MapPost(UploadPath, UploadAsync).DisableAntiforgery();

    private static async Task<IResult> UploadAsync(HttpContext context, IAntiforgery antiforgery, PwmImportService import)
    {
        var tooLarge = $"Choose PwmConfiguration.xml, of at most {PwmImportRequest.MaxBytes / (1024 * 1024)} MB.";
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return Answer(StatusCodes.Status401Unauthorized, "Your session has ended. Sign in again.");
        }

        if (context.Request.ContentLength > MaxUploadBytes || !context.Request.HasFormContentType)
        {
            return Answer(StatusCodes.Status400BadRequest, tooLarge);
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
            return Answer(StatusCodes.Status400BadRequest, tooLarge);
        }

        if (!await antiforgery.IsRequestValidAsync(context))
        {
            return Answer(StatusCodes.Status400BadRequest, "This page has expired. Reload it and try again.");
        }

        if (form.Files[FileField] is not { Length: > 0 and <= PwmImportRequest.MaxBytes } file)
        {
            return Answer(StatusCodes.Status400BadRequest, tooLarge);
        }

        var bytes = new byte[file.Length];
        await using (var stream = file.OpenReadStream())
        {
            await stream.ReadExactlyAsync(bytes, context.RequestAborted);
        }

        try
        {
            var result = await import.ReadAsync(context.User, bytes, context.RequestAborted);
            return result switch
            {
                { Value: { } id } => Results.Json(new { message = "Read.", id }),
                { ErrorCode: BrokerErrorCodes.InvalidSession } => Answer(StatusCodes.Status401Unauthorized, "Your session has ended. Sign in again."),
                { ErrorCode: AdminErrorCodes.ReauthenticationRequired } => Answer(StatusCodes.Status403Forbidden, "Importing settings needs a recent sign-in. Sign in again to continue."),
                { ErrorCode: AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled } => Answer(StatusCodes.Status403Forbidden, "Only SHIP admins can import settings."),
            { ErrorCode: AdminErrorCodes.OutsideAllowedNetworks } => Answer(StatusCodes.Status403Forbidden, Components.Common.ShipText.OutsideAllowedNetworks),
                { ErrorCode: PwmImportErrorCodes.NotPwmConfiguration } => Answer(StatusCodes.Status400BadRequest, result.ErrorMessage ?? "This isn't a PWM configuration file."),
                { ErrorCode: BrokerErrorCodes.Unavailable } => Answer(StatusCodes.Status503ServiceUnavailable, Components.Common.ShipText.Unavailable),
                _ => Answer(StatusCodes.Status500InternalServerError, Components.Common.ShipText.Describe(result.ErrorCode, "The file couldn't be read. Try again.")),
            };
        }
        finally
        {
            // PWM's encrypted secrets are in there; nothing on the portal needs them.
            Array.Clear(bytes);
        }
    }

    private static IResult Answer(int status, string message) => Results.Json(new { message }, statusCode: status);
}
