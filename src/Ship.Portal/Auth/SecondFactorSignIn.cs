using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Ship.Channel;
using Ship.Portal.Profile;

namespace Ship.Portal.Auth;

/// <summary>
/// The second step of signing in: after the password (or Microsoft) checked out, the broker may want a code from the
/// account's authenticator app, or have the account set one up first. The portal keeps the broker's challenge in a
/// short-lived encrypted cookie, asks for the code on <see cref="CodePath"/> (or <see cref="SetupPath"/>), and posts it to
/// <see cref="PostPath"/>; only the broker's answer to that creates the session.
/// </summary>
internal static class SecondFactorSignIn
{
    public const string CodePath = "/signin/code";
    public const string SetupPath = "/signin/setup";
    public const string RecoveryCodesPath = "/signin/recovery-codes";
    public const string PostPath = "/auth/signin/code";

    /// <summary>Gets a passkey request for the waiting sign-in (JSON), for the code page's "Use a passkey".</summary>
    public const string PasskeyOptionsPath = "/auth/signin/passkey/options";

    /// <summary>Posts the passkey's answer; like <see cref="PostPath"/>, only the broker's answer creates the session.</summary>
    public const string PasskeyPostPath = "/auth/signin/passkey";

    /// <summary>"I've saved them" on <see cref="RecoveryCodesPath"/>: lets go of the codes and goes on.</summary>
    public const string RecoveryCodesSavedPath = "/auth/signin/recovery-codes";

    internal const string PendingCookie = "ship.signin2";
    private const string ProtectorPurpose = "Ship.Portal.SecondFactor.v1";
    private static readonly TimeSpan MaxLifetime = TimeSpan.FromMinutes(10);

    /// <summary>A sign-in waiting for its second step, as the portal remembers it between pages.</summary>
    /// <param name="Method">How the first step was done (<see cref="SignInMethods"/>), for the sessions list.</param>
    /// <param name="ProvedAt">
    /// When the first step started: sessions of the account ended after that (a password reset, "Wasn't me") stop this
    /// sign-in from finishing (<see cref="SessionActivity.Start"/>). Unknown counts as long ago.
    /// </param>
    /// <param name="Sid">The account the first step proved, so a code isn't even sent to the broker once its sessions were ended.</param>
    /// <param name="Account">The account's username, for the same check.</param>
    /// <param name="Silent">The first step was made without a click, so finishing it doesn't count as one.</param>
    /// <param name="Passkey">A passkey may be used instead of the code.</param>
    internal sealed record Pending(
        string Challenge, string PortalSessionId, string ReturnUrl, bool Setup, string? Method = null, DateTimeOffset? ProvedAt = null, string? Sid = null, string? Account = null,
        bool Silent = false, bool Passkey = false)
    {
        public override string ToString() => $"{nameof(Pending)} {{ ReturnUrl = {ReturnUrl}, Setup = {Setup} }}";
    }

    public static void MapShipSecondFactor(this WebApplication app)
    {
        app.MapPost(PostPath, VerifyAsync);
        app.MapPost(PasskeyOptionsPath, PasskeyOptionsAsync);
        app.MapPost(PasskeyPostPath, PasskeyVerifyAsync);
        app.MapPost(RecoveryCodesSavedPath, ([FromForm] string? returnUrl, HttpContext context, RecoveryCodeHandoff handoff) =>
        {
            handoff.Release(context.User.FindFirst(ShipClaims.PortalSession)?.Value);
            return Results.LocalRedirect(ShipAuthentication.SafeReturnUrl(returnUrl));
        }).RequireAuthorization();
    }

    /// <summary>
    /// Ends a sign-in the broker answered: a finished one creates the session (and shows new recovery codes once), one that
    /// needs a code goes to the code or set-up page.
    /// </summary>
    /// <param name="provedAt">When the first step (password or Microsoft) started, before the broker was asked.</param>
    public static async Task<IResult> FinishAsync(
        HttpContext context, Channel.SignInResult signIn, string portalSessionId, string returnUrl, string method, DateTimeOffset provedAt)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(signIn);
        if (signIn.SecondFactor is { } challenge)
        {
            if (!challenge.SetupRequired)
            {
                // The broker asks for a code only when it has an authenticator for the account.
                context.RequestServices.GetRequiredService<EnrolledAuthenticators>().Enrolled(signIn.Account);
            }

            var lifetime = challenge.ExpiresAt - context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
            lifetime = lifetime > MaxLifetime || lifetime <= TimeSpan.Zero ? MaxLifetime : lifetime;
            var pending = new Pending(challenge.Token, portalSessionId, returnUrl, challenge.SetupRequired, method, provedAt, signIn.Account.Sid, signIn.Account.SamAccountName,
                context.Items.ContainsKey(SilentSignInMark.SilentItem), challenge.PasskeyAllowed && !challenge.SetupRequired);
            var cookie = CookieOptions(context);
            cookie.MaxAge = lifetime;
            context.Response.Cookies.Append(PendingCookie, Protector(context).Protect(JsonSerializer.Serialize(pending), lifetime), cookie);
            return Results.LocalRedirect(Embedding.DockRoutes.WithSurfaceReturn(challenge.SetupRequired ? SetupPath : CodePath, returnUrl));
        }

        context.Response.Cookies.Delete(PendingCookie, CookieOptions(context));
        if (string.IsNullOrEmpty(signIn.Ticket))
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(BrokerErrorCodes.BrokerError, returnUrl));
        }

        if (!await ShipAuthentication.CompleteSignInAsync(context, signIn, portalSessionId, method, provedAt, returnUrl))
        {
            // The account's sessions were ended (password reset, "Wasn't me") while this sign-in was under way.
            return Results.LocalRedirect(ShipAuthentication.SignInPage(BrokerErrorCodes.InvalidSession, returnUrl));
        }

        returnUrl = await context.RequestServices.GetRequiredService<RecoverySetupGate>().AfterSignInAsync(context, signIn, portalSessionId, returnUrl);
        if (signIn.RecoveryCodes is { Count: > 0 } codes)
        {
            context.RequestServices.GetRequiredService<RecoveryCodeHandoff>().Hold(portalSessionId, codes);
            return Results.LocalRedirect($"{RecoveryCodesPath}?returnUrl={Uri.EscapeDataString(returnUrl)}");
        }

        return Results.LocalRedirect(returnUrl);
    }

    /// <summary>The sign-in waiting for a code in this browser, or null when there is none (or it expired).</summary>
    public static Pending? ReadPending(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Request.Cookies[PendingCookie] is not { Length: > 0 } value)
        {
            return null;
        }

        try
        {
            var pending = JsonSerializer.Deserialize<Pending>(Protector(context).Unprotect(value));
            return pending is { Challenge.Length: > 0, PortalSessionId.Length: > 0 }
                ? pending with { ReturnUrl = ShipAuthentication.SafeReturnUrl(pending.ReturnUrl) }
                : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }

    /// <summary>The setup form's field with the host its page was framed by (<see cref="ProtectFrameHost"/>).</summary>
    public const string FrameHostField = "frameHost";
    private const string FrameHostPurpose = "Ship.Portal.SecondFactor.FrameHost.v1";

    /// <summary>
    /// For the setup form shown in a frame: the host the page's CSP named (the one the browser checked), protected, so the
    /// post that saves the authenticator can record where it was done (event 8028). Null outside a frame or when no single
    /// host was named.
    /// </summary>
    public static string? ProtectFrameHost(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return Embedding.FramePaths.IsNested(context.Request) && context.Items[typeof(Embedding.FrameDecision)] is Embedding.FrameDecision { HostOrigin: { } origin }
            ? FrameHostProtector(context).Protect(origin, MaxLifetime)
            : null;
    }

    /// <summary>The host <see cref="ProtectFrameHost"/> put in the form, or null when it's missing, expired or not SHIP's.</summary>
    internal static string? FrameHostOf(HttpContext context, string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 2048)
        {
            return null;
        }

        try
        {
            return FrameHostProtector(context).Unprotect(value);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public static string PageWithError(bool setup, string error, string? returnUrl = null) =>
        Embedding.DockRoutes.WithSurfaceReturn($"{(setup ? SetupPath : CodePath)}?error={Uri.EscapeDataString(error)}", returnUrl);

    private static async Task<IResult> VerifyAsync(
        [FromForm] string? code, [FromForm(Name = FrameHostField)] string? frameHost, [FromForm] string? returnUrl,
        HttpContext context, AuthenticatorClient authenticators, PasswordAttemptLimiter limiter, SessionActivity activity)
    {
        var (found, stop) = Checked(context, returnUrl, limiter, activity);
        if (found is not { } pending)
        {
            return stop!;
        }

        if (string.IsNullOrWhiteSpace(code) || code.Length > 64)
        {
            return Results.LocalRedirect(PageWithError(pending.Setup, "missing", pending.ReturnUrl));
        }

        var result = await authenticators.SignInVerifyAsync(pending.Challenge, pending.PortalSessionId, code.Trim(), context.Connection.RemoteIpAddress?.ToString(), context.RequestAborted);
        if (result.Value is { } signIn)
        {
            if (pending.Setup)
            {
                context.RequestServices.GetRequiredService<Embedding.FramedAuditor>().Record(context, FrameHostOf(context, frameHost), pending.Account, "set up an authenticator app while signing in");
            }

            if (pending.Silent)
            {
                context.Items[SilentSignInMark.SilentItem] = true;
            }

            return await FinishAsync(context, signIn, pending.PortalSessionId, pending.ReturnUrl, SignInMethods.Known(pending.Method), pending.ProvedAt ?? DateTimeOffset.MinValue);
        }

        if (result.ErrorCode is AuthenticatorErrorCodes.ChallengeExpired or AuthenticatorErrorCodes.Unavailable)
        {
            context.Response.Cookies.Delete(PendingCookie, CookieOptions(context));
            return Results.LocalRedirect(ShipAuthentication.SignInPage(result.ErrorCode, pending.ReturnUrl));
        }

        return Results.LocalRedirect(PageWithError(pending.Setup, result.ErrorCode ?? BrokerErrorCodes.BrokerError, pending.ReturnUrl));
    }

    /// <summary>
    /// A passkey request for the waiting sign-in, as JSON for the code page's script: <c>{ "options": ... }</c>, or
    /// <c>{ "error": ... }</c> with nothing to try (go to <c>redirect</c> when it's there). Checks nothing, so it doesn't count.
    /// </summary>
    private static async Task<IResult> PasskeyOptionsAsync([FromForm] string? returnUrl, HttpContext context, PasskeyClient passkeys, SessionActivity activity)
    {
        context.Response.Headers.CacheControl = "no-store";
        var (found, stop) = Checked(context, returnUrl, limiter: null, activity);
        if (found is not { Passkey: true } pending)
        {
            return Results.Json(new { error = "expired", redirect = stop is null ? null : ShipAuthentication.SignInPage(AuthenticatorErrorCodes.ChallengeExpired, "/") });
        }

        var result = await passkeys.SignInBeginAsync(pending.Challenge, pending.PortalSessionId, context.RequestAborted);
        if (result.Value is { } setup)
        {
            return Results.Json(new { options = setup.OptionsJson });
        }

        return result.ErrorCode == AuthenticatorErrorCodes.ChallengeExpired
            ? Results.Json(new { error = result.ErrorCode, redirect = ShipAuthentication.SignInPage(AuthenticatorErrorCodes.ChallengeExpired, pending.ReturnUrl) })
            : Results.Json(new { error = result.ErrorCode ?? BrokerErrorCodes.BrokerError });
    }

    /// <summary>The passkey's answer: like a code, it goes to the broker, and only its answer creates the session.</summary>
    private static async Task<IResult> PasskeyVerifyAsync(
        [FromForm] string? response, [FromForm] string? returnUrl, HttpContext context, PasskeyClient passkeys, PasswordAttemptLimiter limiter, SessionActivity activity)
    {
        var (found, stop) = Checked(context, returnUrl, limiter, activity);
        if (found is not { } pending)
        {
            return stop!;
        }

        if (!pending.Passkey || string.IsNullOrEmpty(response) || response.Length > 64 * 1024)
        {
            return Results.LocalRedirect(PageWithError(false, "passkey_missing", pending.ReturnUrl));
        }

        var result = await passkeys.SignInVerifyAsync(pending.Challenge, pending.PortalSessionId, response, context.Connection.RemoteIpAddress?.ToString(), context.RequestAborted);
        if (result.Value is { } signIn)
        {
            if (pending.Silent)
            {
                context.Items[SilentSignInMark.SilentItem] = true;
            }

            return await FinishAsync(context, signIn, pending.PortalSessionId, pending.ReturnUrl, SignInMethods.Known(pending.Method), pending.ProvedAt ?? DateTimeOffset.MinValue);
        }

        if (result.ErrorCode is AuthenticatorErrorCodes.ChallengeExpired or AuthenticatorErrorCodes.Unavailable)
        {
            context.Response.Cookies.Delete(PendingCookie, CookieOptions(context));
            return Results.LocalRedirect(ShipAuthentication.SignInPage(result.ErrorCode, pending.ReturnUrl));
        }

        return Results.LocalRedirect(PageWithError(false, result.ErrorCode ?? BrokerErrorCodes.BrokerError, pending.ReturnUrl));
    }

    /// <summary>
    /// What every second step checks before the broker sees it: a waiting sign-in in this browser, sessions not ended since it
    /// started, and the per-address limit. The pending sign-in, or where to send the browser instead.
    /// </summary>
    /// <param name="limiter">The per-address limit, for a step that checks a code or a passkey; null for one that checks nothing.</param>
    private static (Pending? Pending, IResult? Stop) Checked(HttpContext context, string? returnUrl, PasswordAttemptLimiter? limiter, SessionActivity activity)
    {
        if (ReadPending(context) is not { } pending)
        {
            // The fixed popup completion address is safe too: a retry must still tell the frame that opened this sign-in.
            return (null, Results.LocalRedirect(ShipAuthentication.SignInPage(AuthenticatorErrorCodes.ChallengeExpired,
                Embedding.DockRoutes.SafeSurfaceReturn(returnUrl) ?? "/")));
        }

        // Signed in by a click since this sign-in, made without one, started: that account stays.
        if (pending.Silent && context.User.Identity?.IsAuthenticated == true)
        {
            context.Response.Cookies.Delete(PendingCookie, CookieOptions(context));
            return (null, Results.LocalRedirect(pending.ReturnUrl));
        }

        // Checked before the broker sees the code: a sign-in that started before the account's sessions were ended (a password
        // reset, "Wasn't me") mustn't finish, and mustn't set up an authenticator on the account either. One from before this
        // check existed names no account and is treated the same. So is one made without a click, once signed out here.
        if (pending is not { Sid.Length: > 0, Account.Length: > 0, ProvedAt: { } proved } || activity.EndedSince(pending.Sid, pending.Account, proved) ||
            (pending.Silent && SilentSignInMark.IsSignedOut(context)))
        {
            context.Response.Cookies.Delete(PendingCookie, CookieOptions(context));
            return (null, Results.LocalRedirect(ShipAuthentication.SignInPage(BrokerErrorCodes.InvalidSession, pending.ReturnUrl)));
        }

        if (limiter is not null && !limiter.TryAcquire(context.Connection.RemoteIpAddress?.ToString()))
        {
            return (null, Results.LocalRedirect(PageWithError(pending.Setup, BrokerErrorCodes.Throttled, pending.ReturnUrl)));
        }

        return (pending, null);
    }

    private static ITimeLimitedDataProtector FrameHostProtector(HttpContext context) =>
        context.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(FrameHostPurpose).ToTimeLimitedDataProtector();

    private static ITimeLimitedDataProtector Protector(HttpContext context) =>
        context.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(ProtectorPurpose).ToTimeLimitedDataProtector();

    private static CookieOptions CookieOptions(HttpContext context) => new()
    {
        Path = "/",
        HttpOnly = true,
        Secure = context.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        IsEssential = true,
    };
}
