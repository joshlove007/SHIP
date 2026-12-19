using Microsoft.AspNetCore.Mvc;
using Ship.Portal.Auth;

namespace Ship.Portal.Components.Layout;

/// <summary>
/// Light or dark, remembered in the browser so the server renders the right one from the first paint (no light flash at
/// night). <c>ship-theme</c> holds a choice made with the app bar button; without one SHIP follows the device, which the
/// portal's script notes in <c>ship-theme-system</c> on every page. Neither cookie is a secret or trusted for anything
/// else, and only the two known values are read.
/// </summary>
internal static class ThemePreference
{
    public const string CookieName = "ship-theme";
    public const string SystemCookieName = "ship-theme-system";
    public const string PostPath = "/theme";
    public const string Dark = "dark";
    public const string Light = "light";

    private static readonly TimeSpan Lifetime = TimeSpan.FromDays(365);

    /// <summary>"dark" or "light" for a known value, otherwise null.</summary>
    public static string? Parse(string? value) => value is Dark or Light ? value : null;

    /// <summary>The choice made with the theme button, or null to follow the device.</summary>
    public static string? Chosen(IRequestCookieCollection cookies) => Parse(cookies[CookieName]);

    /// <summary>Whether to render dark: the choice made, else what the device asked for last time, else light.</summary>
    public static bool IsDark(IRequestCookieCollection cookies) => (Chosen(cookies) ?? Parse(cookies[SystemCookieName])) == Dark;

    /// <summary>
    /// The theme button on plain-HTML pages (sign-in and its steps), which have no live connection: a form post that saves
    /// the choice and comes back to the same page.
    /// </summary>
    public static void MapShipTheme(this WebApplication app) =>
        app.MapPost(PostPath, ([FromForm] string? mode, [FromForm] string? returnUrl, HttpContext context) =>
        {
            if (Parse(mode) is { } chosen)
            {
                context.Response.Cookies.Append(CookieName, chosen, new CookieOptions
                {
                    Path = "/",
                    MaxAge = Lifetime,
                    SameSite = SameSiteMode.Lax,
                    Secure = context.Request.IsHttps,
                    // The page's script changes it too, when the button is used on a live page.
                    HttpOnly = false,
                    IsEssential = true,
                });
            }

            return Results.LocalRedirect(ShipAuthentication.SafeReturnUrl(returnUrl));
        });
}
