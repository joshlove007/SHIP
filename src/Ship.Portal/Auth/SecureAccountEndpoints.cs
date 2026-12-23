using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Auth;

/// <summary>
/// "Wasn't me" links from security emails. Opening one (<see cref="PagePath"/>) only shows a page: mail scanners open links
/// too. "Secure my account" posts the token to <see cref="PostPath"/>; the broker checks it and uses it up, and every
/// session of the account it names ends. A link that can't be used (damaged, expired, used, or links are off) always gets
/// the same answer, which names nobody.
/// </summary>
internal static class SecureAccountEndpoints
{
    public const string PagePath = "/secure-account";
    public const string PostPath = "/auth/secure-account";

    public const string Done = "done";
    public const string Invalid = "invalid";
    public const string Unavailable = "unavailable";

    /// <summary>Posted from a frame whose host can't (or can no longer) do this: nothing was done.</summary>
    public const string OwnWindow = "own-window";

    public static void MapShipSecureAccount(this WebApplication app) => app.MapPost(PostPath, SecureAsync);

    private static async Task<IResult> SecureAsync(
        [FromForm] string? token, [FromForm(Name = SecondFactorSignIn.FrameHostField)] string? frameHost,
        HttpContext context, BrokerClient broker, SessionRevocations revocations, PasswordAttemptLimiter limiter, Embedding.FramedAuditor audit,
        Embedding.DockHosts hosts, Embedding.FrameAncestors ancestors)
    {
        if (!limiter.TryAcquire(context.Connection.RemoteIpAddress?.ToString()))
        {
            return Results.LocalRedirect(Page(Unavailable, token));
        }

        if (string.IsNullOrEmpty(token) || token.Length > SecureAccountRequest.MaxTokenLength)
        {
            return Results.LocalRedirect(Page(Invalid, null));
        }

        // A form already open in a frame acts only while the host its page named still does everything; the response's
        // headers can't undo what the post does. Without a host SHIP can verify, nothing happens. The link isn't used up.
        var framedBy = SecondFactorSignIn.FrameHostOf(context, frameHost);
        if (Embedding.FramePaths.IsNested(context.Request) || !string.IsNullOrEmpty(frameHost))
        {
            await hosts.RefreshNowAsync();
            if (framedBy is null || !ancestors.FullAppOrigins.Contains(framedBy, StringComparer.Ordinal))
            {
                return Results.LocalRedirect(Page(OwnWindow, null));
            }
        }

        // Not the request's token: once the broker has used the link up, the sessions must end even if the browser gave up
        // waiting (a double click, a dropped connection).
        var result = await broker.SecureAccountAsync(token, CancellationToken.None);
        if (result.Value is not { } account)
        {
            return result.ErrorCode is BrokerErrorCodes.Unavailable or BrokerErrorCodes.BrokerError or BrokerErrorCodes.Throttled
                ? Results.LocalRedirect(Page(Unavailable, token))
                : Results.LocalRedirect(Page(Invalid, null));
        }

        revocations.SecureAccount(account.Sid, account.SamAccountName);
        SilentSignInMark.SignOut(context);
        audit.Record(context, framedBy, account.SamAccountName, "signed out everywhere with a \"Wasn't me\" link");
        if (string.Equals(context.User.FindFirstValue(ClaimTypes.PrimarySid), account.Sid, StringComparison.OrdinalIgnoreCase))
        {
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        }

        return Results.LocalRedirect(Page(Done, null));
    }

    // Only a failure that may pass keeps the token in the address, so trying again works; nothing else ever repeats it.
    private static string Page(string result, string? token) =>
        $"{PagePath}?result={result}" + (token is null ? string.Empty : $"&t={Uri.EscapeDataString(token)}");
}
