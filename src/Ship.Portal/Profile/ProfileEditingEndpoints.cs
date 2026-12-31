using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;
using Ship.Channel;

namespace Ship.Portal.Profile;

/// <summary>
/// The photo upload. The browser crops and encodes the photo and posts it here, because image data is far over the
/// 32 KB limit of a Blazor connection's messages. The portal only checks sizes; the broker checks the images themselves.
/// </summary>
internal static class ProfileEditingEndpoints
{
    public const string PhotoPath = "/me/photo";
    public const string PhotoField = "photo";
    public const string ThumbnailField = "thumbnail";

    /// <summary>Both images at their limits plus room for multipart headers and the antiforgery token.</summary>
    internal const int MaxUploadBytes = ProfilePhotoLimits.MaxPhotoBytes + ProfilePhotoLimits.MaxThumbnailBytes + (16 * 1024);

    public static void AddShipProfileEditing(this WebApplicationBuilder builder) =>
        builder.Services.AddScoped<ProfileEditingClient>();

    public static void MapShipProfileEditing(this WebApplication app) =>
        // The form is read with tighter limits than the defaults before the antiforgery check, so that's done by hand.
        app.MapPost(PhotoPath, UploadPhotoAsync).DisableAntiforgery();

    private static async Task<IResult> UploadPhotoAsync(HttpContext context, IAntiforgery antiforgery, ProfileEditingClient profiles)
    {
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return Answer(StatusCodes.Status401Unauthorized, "Your session has ended. Sign in again.");
        }

        if (context.Request.ContentLength > MaxUploadBytes)
        {
            return TooLarge();
        }

        if (!context.Request.HasFormContentType)
        {
            return Answer(StatusCodes.Status400BadRequest, "Send the photo as a form upload.");
        }

        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } bodyLimit)
        {
            bodyLimit.MaxRequestBodySize = MaxUploadBytes;
        }

        // Kept in memory (the container's filesystem is read-only), and small.
        context.Features.Set<IFormFeature>(new FormFeature(context.Request, new FormOptions
        {
            MemoryBufferThreshold = MaxUploadBytes,
            MultipartBodyLengthLimit = MaxUploadBytes,
            ValueCountLimit = 8,
        }));
        IFormCollection form;
        try
        {
            form = await context.Request.ReadFormAsync(context.RequestAborted);
        }
        catch (Exception ex) when (ex is InvalidDataException or BadHttpRequestException)
        {
            return TooLarge();
        }

        if (!await antiforgery.IsRequestValidAsync(context))
        {
            return Answer(StatusCodes.Status400BadRequest, "This page has expired. Reload it and try again.");
        }

        if (form.Files[PhotoField] is not { } photo || form.Files[ThumbnailField] is not { } thumbnail)
        {
            return Answer(StatusCodes.Status400BadRequest, "The photo is missing from the upload.");
        }

        if (photo.Length > ProfilePhotoLimits.MaxPhotoBytes || thumbnail.Length > ProfilePhotoLimits.MaxThumbnailBytes)
        {
            return TooLarge();
        }

        var result = await profiles.SetPhotoAsync(context.User, await ReadAsync(photo, context.RequestAborted), await ReadAsync(thumbnail, context.RequestAborted), context.RequestAborted);
        if (result.Value is not null)
        {
            return Results.Json(new { message = "Your photo was updated.", saved = true });
        }

        // Half of it went in (the photo but not the thumbnail, say): the page still has to tell a host something changed.
        if (result.ErrorCode == ProfileErrorCodes.PartlySaved)
        {
            return Results.Json(new { message = ProfileEditingClient.Explain(result), saved = true }, statusCode: StatusCodes.Status502BadGateway);
        }

        return result.ErrorCode switch
        {
            BrokerErrorCodes.InvalidSession => Answer(StatusCodes.Status401Unauthorized, "Your session has ended. Sign in again."),
            ProfileErrorCodes.InvalidPhoto or ProfileErrorCodes.InvalidValue or BrokerErrorCodes.InvalidRequest => Answer(StatusCodes.Status400BadRequest, ProfileEditingClient.Explain(result)),
            ProfileErrorCodes.PhotoDisabled or BrokerErrorCodes.Denied => Answer(StatusCodes.Status403Forbidden, ProfileEditingClient.Explain(result)),
            BrokerErrorCodes.Unavailable => Answer(StatusCodes.Status503ServiceUnavailable, ProfileEditingClient.Explain(result)),
            _ => Answer(StatusCodes.Status502BadGateway, ProfileEditingClient.Explain(result)),
        };
    }

    private static async Task<byte[]> ReadAsync(IFormFile file, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream((int)file.Length);
        await file.CopyToAsync(buffer, cancellationToken);
        return buffer.ToArray();
    }

    private static IResult TooLarge() =>
        Answer(StatusCodes.Status413PayloadTooLarge, $"The photo is too large. It can be at most {ProfilePhotoLimits.MaxPhotoBytes / 1024} KB.");

    private static IResult Answer(int status, string message) => Results.Json(new { message }, statusCode: status);
}
