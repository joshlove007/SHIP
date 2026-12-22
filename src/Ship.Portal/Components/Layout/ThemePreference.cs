using Microsoft.AspNetCore.Mvc;
using Ship.Portal.Auth;

namespace Ship.Portal.Components.Layout;

/// <summary>
/// System, light or dark, remembered in the browser so the server renders the right one from the first paint (no light
/// flash at night). <c>ship-theme</c> holds light or dark chosen with the app bar's theme menu; without it (System, the
/// default, or after choosing System, which clears it) SHIP follows the device, which the portal's script notes in
/// <c>ship-theme-system</c> on every page. Neither cookie is a secret or trusted for anything else, and only the known
/// values are read.
/// </summary>
internal static class ThemePreference
{
    public const string CookieName = "ship-theme";
    public const string SystemCookieName = "ship-theme-system";
    public const string PostPath = "/theme";
    public const string Dark = "dark";
    public const string Light = "light";
    public const string SystemTheme = "system";

    private static readonly TimeSpan Lifetime = TimeSpan.FromDays(365);

    /// <summary>"dark" or "light" for a known value, otherwise null.</summary>
    public static string? Parse(string? value) => value is Dark or Light ? value : null;

    /// <summary>The choice made with the theme button, or null to follow the device.</summary>
    public static string? Chosen(IRequestCookieCollection cookies) => Parse(cookies[CookieName]);

    /// <summary>Whether to render dark: the choice made, else what the device asked for last time, else light.</summary>
    public static bool IsDark(IRequestCookieCollection cookies) => (Chosen(cookies) ?? Parse(cookies[SystemCookieName])) == Dark;

    /// <summary>"system", "light" or "dark" for a value the theme menu may post, otherwise null.</summary>
    public static string? ParseChoice(string? value) => value is SystemTheme ? SystemTheme : Parse(value);

    /// <summary>What the theme menu shows as chosen: light or dark when one was picked, otherwise System.</summary>
    public static string ChoiceOf(bool dark, bool chosen) => !chosen ? SystemTheme : dark ? Dark : Light;

    /// <summary>
    /// The theme menu on plain-HTML pages (sign-in and its steps), which have no live connection: a form post that saves
    /// the choice (System clears it) and comes back to the same page. Anything else is ignored.
    /// </summary>
    public static void MapShipTheme(this WebApplication app) =>
        app.MapPost(PostPath, ([FromForm] string? mode, [FromForm] string? returnUrl, HttpContext context) =>
        {
            var options = new CookieOptions
            {
                Path = "/",
                SameSite = SameSiteMode.Lax,
                Secure = context.Request.IsHttps,
                // The page's script changes it too, when the menu is used on a live page.
                HttpOnly = false,
                IsEssential = true,
            };
            switch (ParseChoice(mode))
            {
                case SystemTheme:
                    context.Response.Cookies.Delete(CookieName, options);
                    break;
                case { } chosen:
                    options.MaxAge = Lifetime;
                    context.Response.Cookies.Append(CookieName, chosen, options);
                    break;
            }

            return Results.LocalRedirect(ShipAuthentication.SafeReturnUrl(returnUrl));
        });
}
