using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using Ship.Broker.Core;
using Ship.Portal.Auth;
using Ship.Portal.Components.Sidebar;
using Ship.Portal.Favorites;
using Ship.Portal.Hosting;

namespace Ship.Portal.Preferences;

/// <summary>
/// Each person's layout choice (top bar or sidebar): kept with their profile in the portal's data folder, under
/// <c>layout/</c>, so it follows them to another browser, and in a cookie, as the theme is.
/// </summary>
internal sealed partial class LayoutPreferences(string dataPath, ILogger<LayoutPreferences> logger)
{
    public const string CookieName = "ship-layout";
    public const string PostPath = "/layout";
    public const string AppDefault = OwLayoutChoice.TopBar;
    public const string FolderName = "layout";

    private static readonly TimeSpan Lifetime = TimeSpan.FromDays(365);

    private readonly string _folder = Path.Combine(dataPath, FolderName);

    /// <summary>The layout this signed-in person gets in this browser.</summary>
    public string For(ClaimsPrincipal user, IRequestCookieCollection cookies) =>
        OwLayoutChoice.From(Read(user), cookies[CookieName], AppDefault);

    private string? Read(ClaimsPrincipal user)
    {
        if (AdminPins.KeyFor(user) is not { } key)
        {
            return null;
        }

        try
        {
            var file = new FileInfo(Path.Combine(_folder, key));
            return file.Exists && file.Length <= 16 ? OwLayoutChoice.Parse(File.ReadAllText(file.FullName)) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Saves a known choice with the person's profile. A failure leaves the cookie to remember it.</summary>
    public void Save(ClaimsPrincipal user, string choice)
    {
        if (AdminPins.KeyFor(user) is not { } key || OwLayoutChoice.Parse(choice) is null)
        {
            return;
        }

        try
        {
            PrivateDirectory.Ensure(_folder);
            StagedFile.Write(Path.Combine(_folder, key), System.Text.Encoding.ASCII.GetBytes(choice));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogNotSaved(logger, ex.Message);
        }
    }

    /// <summary>The Appearance card's form post: saves the signed-in person's choice and comes back.</summary>
    public static void Map(WebApplication app) =>
        app.MapPost(PostPath, ([FromForm] string? layout, [FromForm] string? returnUrl, HttpContext context, LayoutPreferences preferences) =>
        {
            if (OwLayoutChoice.Parse(layout) is { } choice)
            {
                preferences.Save(context.User, choice);
                context.Response.Cookies.Append(CookieName, choice, new CookieOptions
                {
                    Path = "/",
                    SameSite = SameSiteMode.Lax,
                    Secure = context.Request.IsHttps,
                    HttpOnly = true,
                    IsEssential = true,
                    MaxAge = Lifetime,
                });
            }

            return Results.LocalRedirect(ShipAuthentication.SafeReturnUrl(returnUrl));
        }).RequireAuthorization();

    [LoggerMessage(EventId = 9110, Level = LogLevel.Warning, Message = "A layout choice couldn't be saved ({Reason}); this browser's cookie still remembers it.")]
    private static partial void LogNotSaved(ILogger logger, string reason);
}
