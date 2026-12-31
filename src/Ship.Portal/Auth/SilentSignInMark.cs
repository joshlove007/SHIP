namespace Ship.Portal.Auth;

/// <summary>
/// What this browser remembers so that SHIP doesn't sign it in without a click again (see
/// <see cref="EntraSignInEndpoints.UseShipSilentSignIn"/>): that it was tried already (for a few minutes), or that
/// someone signed out (until the next sign-in). The cookie grants nothing; it can only stop an attempt.
/// </summary>
internal static class SilentSignInMark
{
    internal const string Cookie = "ship.silent";
    // Not 1.5.0's "tried", which a browser that restores sessions may still hold: that one no longer counts.
    private const string Tried = "waiting";
    private const string SignedOut = "out";

    /// <summary>Set on a request whose sign-in was made without a click.</summary>
    internal const string SilentItem = "ship.silent.signin";

    /// <summary>Set on a silent sign-in that continues into a portal, so it isn't kept at SHIP's own address.</summary>
    internal const string OnwardItem = "ship.silent.onward";

    // For this request's own checks: the cookie just set isn't in it.
    private const string SignedOutItem = "ship.silent.out";

    // A silent sign-in the session doesn't survive must not start another at once.
    private static readonly TimeSpan LoopWindow = TimeSpan.FromMinutes(1);

    // Short, not "until the browser closes": a browser that restores its session keeps those cookies for good, and the
    // person may sign in to Microsoft after the first try.
    private static readonly TimeSpan TriedLifetime = TimeSpan.FromMinutes(5);

    // As long as browsers keep any cookie.
    private static readonly TimeSpan SignedOutLifetime = TimeSpan.FromDays(400);

    public static bool Blocks(HttpContext context) =>
        context.Items.ContainsKey(SignedOutItem) || context.Request.Cookies[Cookie] is Tried or SignedOut;

    /// <summary>
    /// Someone signed out here (not merely that it was tried), so an attempt already under way mustn't finish either.
    /// </summary>
    public static bool IsSignedOut(HttpContext context) =>
        context.Items.ContainsKey(SignedOutItem) || context.Request.Cookies[Cookie] == SignedOut;

    /// <summary>A sign-out, or a session someone ended.</summary>
    public static void SignOut(HttpContext context)
    {
        // Apps' sign-ins from this browser need a click too.
        Oidc.OidcSignedOutMark.Set(context);
        context.Items[SignedOutItem] = true;
        Set(context, SignedOut, SignedOutLifetime);
    }

    public static void Try(HttpContext context)
    {
        // Never weakens a sign-out into something that runs out.
        if (!IsSignedOut(context))
        {
            Set(context, Tried, TriedLifetime);
        }
    }

    public static void SignedIn(HttpContext context)
    {
        if (context.Items.ContainsKey(SilentItem))
        {
            Set(context, Tried, LoopWindow);
        }
        else if (Blocks(context))
        {
            context.Response.Cookies.Delete(Cookie, Options(context));
        }
    }

    private static void Set(HttpContext context, string value, TimeSpan? lifetime)
    {
        var options = Options(context);
        options.MaxAge = lifetime;
        context.Response.Cookies.Append(Cookie, value, options);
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
