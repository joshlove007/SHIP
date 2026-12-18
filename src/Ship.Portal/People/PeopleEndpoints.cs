using Microsoft.AspNetCore.Diagnostics;
using Ship.Portal.Auth;

namespace Ship.Portal.People;

/// <summary>
/// People search: the broker client, and people's photos as images. Photos go over HTTP rather than through the Blazor
/// connection (whose messages are limited to 32 KB), and each one is read from the directory as the signed-in user.
/// </summary>
internal static class PeopleEndpoints
{
    public static string PhotoPath(Guid id, bool large = false) => $"/people/{id:D}/photo{(large ? "?size=large" : string.Empty)}";

    public static void AddShipPeople(this WebApplicationBuilder builder) =>
        builder.Services.AddSingleton<PeopleClient>();

    public static void MapShipPeople(this WebApplication app) =>
        app.MapGet("/people/{id:guid}/photo", GetPhotoAsync).RequireAuthorization();

    private static async Task<IResult> GetPhotoAsync(HttpContext context, Guid id, string? size, PeopleClient people)
    {
        // A missing photo is common (initials show instead), so answer with a bare 404 rather than the not-found page.
        if (context.Features.Get<IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        // Who may see which photo depends on who is signed in, so the browser must never reuse one.
        context.Response.Headers.CacheControl = "no-store";
        var result = await people.GetPhotoAsync(context.User, id, string.Equals(size, "large", StringComparison.Ordinal), context.RequestAborted);
        return result.Value?.DataUrl is { } dataUrl && ShipAuthentication.TryParseDataUrl(dataUrl, out var type, out var bytes)
            ? Results.File(bytes, type)
            : Results.NotFound();
    }
}
