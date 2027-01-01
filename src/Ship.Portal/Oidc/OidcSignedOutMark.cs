namespace Ship.Portal.Oidc;

/// <summary>
/// What this browser remembers after a sign-out (of SHIP, or of an app through SHIP's sign-out page): that the next "Sign in with
/// SHIP" from it must not go through without a click. While it's set, an app's sign-in shows the Continue page (who's signed in,
/// and a way to use another account) as for <c>prompt=select_account</c>, and a silent one (<c>prompt=none</c>) is told
/// <c>interaction_required</c>. Continuing, or signing in to SHIP again, clears it. It lasts as long as a SHIP session can, after
/// which there's no session left to continue anyway. The cookie grants nothing; it can only add a click.
/// </summary>
internal static class OidcSignedOutMark
{
    internal const string Cookie = "ship.oidc.out";

    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(8);

    // For this request's own checks: a cookie set on this response isn't in it.
    private const string SetItem = "ship.oidc.out.set";

    public static bool IsSet(HttpContext context) =>
        context.Items.ContainsKey(SetItem) || context.Request.Cookies.ContainsKey(Cookie);

    public static void Set(HttpContext context)
    {
        context.Items[SetItem] = true;
        var options = Options(context);
        options.MaxAge = Lifetime;
        context.Response.Cookies.Append(Cookie, "1", options);
    }

    public static void Clear(HttpContext context)
    {
        // Also when this request set it (a session cookie refused earlier in it): the later deletion wins.
        if (context.Items.Remove(SetItem) | context.Request.Cookies.ContainsKey(Cookie))
        {
            context.Response.Cookies.Delete(Cookie, Options(context));
        }
    }

    private static CookieOptions Options(HttpContext context) => new()
    {
        Path = "/",
        HttpOnly = true,
        Secure = context.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        IsEssential = true,
    };
}
