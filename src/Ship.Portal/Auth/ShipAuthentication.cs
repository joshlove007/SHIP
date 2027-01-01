using System.Buffers.Text;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Mvc;
using Ship.Channel;
using Ship.Portal.BotCheck;
using Ship.Portal.Broker;

namespace Ship.Portal.Auth;

internal static class ShipClaims
{
    public const string Ticket = "ship:ticket";
    public const string PortalSession = "ship:psid";
    public const string TicketExpires = "ship:exp";
    public const string DisplayName = "ship:display";
    public const string UserPrincipalName = "ship:upn";

    /// <summary>How the user signed in, as the broker's ticket records it (<see cref="AuthenticationMethodReferences"/>), one claim per value, in order.</summary>
    public const string Amr = "ship:amr";

    /// <summary>The account's objectGUID, as the broker's ticket records it.</summary>
    public const string ObjectGuid = "ship:guid";

    /// <summary>When a second factor was proven (Unix seconds), as the broker's ticket records it.</summary>
    public const string MfaAt = "ship:mfa_at";

    /// <summary>The app sign-in request this session was signed in for again (<see cref="Oidc.OidcReauthentication"/>).</summary>
    public const string SignedInFor = "ship:reauth";

    public static SessionRequest ToSessionRequest(ClaimsPrincipal user) =>
        new(user.FindFirstValue(Ticket) ?? string.Empty, user.FindFirstValue(PortalSession) ?? string.Empty);

    /// <summary>
    /// The same, with the browser's address for the broker's <c>Admin:AllowedNetworks</c> check (null when the portal can't
    /// vouch for it) and whether the portal has the explicit proxy list it needs to vouch for any address.
    /// </summary>
    public static SessionRequest ToSessionRequest(ClaimsPrincipal user, ClientAddress address) =>
        ToSessionRequest(user) with { ClientAddress = address.Verified, NoTrustedProxies = !address.ProxiesConfigured };

    public static string DisplayNameOf(ClaimsPrincipal user) =>
        user.FindFirstValue(DisplayName) ?? user.Identity?.Name ?? "Signed in";

    /// <summary>
    /// What the session's ticket records about the sign-in. Empty <see cref="SignInFacts.Amr"/> and nulls for a session from
    /// before the portal kept them, or from a broker that doesn't say: nothing is known then, not "no second factor".
    /// </summary>
    public static SignInFacts SignInFactsOf(ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return new SignInFacts(
            [.. user.FindAll(Amr).Select(claim => claim.Value)],
            Guid.TryParse(user.FindFirstValue(ObjectGuid), out var guid) ? guid : null,
            long.TryParse(user.FindFirstValue(MfaAt), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds is > 0 and < 253402300800
                ? DateTimeOffset.FromUnixTimeSeconds(seconds)
                : null);
    }

    /// <summary>
    /// The account's objectGUID as Dock writes a <c>user</c> subject (36 characters, lower case), for comparing with the host's
    /// person (A18); null for a session from before the ticket carried it.
    /// </summary>
    public static string? DockPersonOf(ClaimsPrincipal user) =>
        SignInFactsOf(user).ObjectGuid is { } guid && guid != Guid.Empty ? guid.ToString("D") : null;

    /// <summary>The claims for what <paramref name="signIn"/>'s ticket records about the sign-in (see <see cref="SignInFactsOf"/>).</summary>
    public static IEnumerable<Claim> SignInFactClaims(Channel.SignInResult signIn)
    {
        ArgumentNullException.ThrowIfNull(signIn);
        foreach (var method in signIn.Amr ?? [])
        {
            yield return new Claim(Amr, method);
        }

        if (signIn.ObjectGuid is { } guid)
        {
            yield return new Claim(ObjectGuid, guid.ToString("D"));
        }

        if (signIn.MfaAt is { } mfaAt)
        {
            yield return new Claim(MfaAt, mfaAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
        }
    }
}

/// <summary>What a session's broker ticket records about how the user signed in, for step-up checks and an OIDC provider.</summary>
/// <param name="Amr">The methods in order (<see cref="AuthenticationMethodReferences"/>), such as <c>pwd</c>, <c>otp</c>, <c>mfa</c>.</param>
/// <param name="ObjectGuid">The account's objectGUID, or null when unknown.</param>
/// <param name="MfaAt">When a second factor was proven, or null when none was (or it isn't known when).</param>
internal sealed record SignInFacts(IReadOnlyList<string> Amr, Guid? ObjectGuid, DateTimeOffset? MfaAt);

/// <summary>
/// Sign-in for the portal. The broker checks the password and issues a ticket; the portal keeps that ticket in an
/// encrypted, HTTP-only cookie and sends it back to the broker with every request made for the user.
/// </summary>
internal static class ShipAuthentication
{
    public const string SignInPath = "/signin";

    /// <summary>The session cookie's name; <c>__Host-ship.session</c> over https (see <see cref="Hosting.HostCookies"/>).</summary>
    public const string SessionCookie = "ship.session";

    /// <summary>A sign-out form's field naming the Dock surface it was on, to go back to (only a surface path counts).</summary>
    public const string SurfaceReturnField = "surface";

    /// <param name="dataPath">The portal's data folder, where the list of signed-in sessions is kept (<see cref="SessionStore"/>).</param>
    public static void AddShipAuthentication(this WebApplicationBuilder builder, string dataPath)
    {
        builder.Services.AddSingleton<BrokerClient>();
        builder.Services.AddScoped<Profile.AuthenticatorClient>();
        builder.Services.AddScoped<Profile.PasskeyClient>();
        builder.Services.AddSingleton<RecoveryCodeHandoff>();
        builder.Services.AddSingleton<RecoverySetupGate>();
        builder.Services.AddSingleton<PasswordAttemptLimiter>();
        builder.Services.AddSingleton(services => new SessionActivity(
            services.GetRequiredService<TimeProvider>(),
            new SessionStore(Path.Combine(dataPath, SessionStore.FileName)),
            services.GetRequiredService<ILogger<SessionActivity>>()));
        builder.Services.AddSingleton<SessionRevocations>();
        builder.Services.AddSingleton(services => new SessionChains(
            Path.Combine(dataPath, SessionChains.FileName), services.GetRequiredService<TimeProvider>(), services.GetRequiredService<ILogger<SessionChains>>()));
        builder.Services.AddSingleton(services => new Oidc.OidcAccountApps(
            Path.Combine(dataPath, Oidc.OidcAccountApps.FileName), services.GetRequiredService<TimeProvider>(), services.GetRequiredService<ILogger<Oidc.OidcAccountApps>>()));
        builder.Services.AddScoped<SignInRedirect>();
        builder.Services.AddScoped<AuthenticationStateProvider, ShipAuthenticationStateProvider>();
        builder.Services.AddScoped<CircuitHandler, SessionActivityCircuitHandler>();
        builder.Services.AddScoped<CircuitHandler, SignInRedirectCircuitHandler>();
        builder.Services.AddHttpContextAccessor();
        builder.Services.Configure<AntiforgeryOptions>(options => options.Cookie.Name = Hosting.HostCookies.Antiforgery);
        builder.Services.AddScoped<ClientAddress>();
        builder.Services.AddScoped<CircuitHandler, ClientAddressCircuitHandler>();
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(options =>
            {
                options.Cookie.Name = SessionCookie;
                options.Cookie.HttpOnly = true;
                // Lax still works inside an Organizr tab on the same site (for example homepage.example.com and
                // passwords.example.com), while blocking cross-site use.
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                // The cookie lives as long as the broker ticket; the 30 minute idle timeout is enforced server-side by
                // SessionActivity, which also sees activity inside open Blazor circuits.
                options.ExpireTimeSpan = SessionTicketLifetime;
                options.SlidingExpiration = false;
                options.LoginPath = SignInPath;
                options.AccessDeniedPath = SignInPath;
                options.ReturnUrlParameter = "returnUrl";
                // Sign-in lands on the home page anyway, so a visit to "/" goes to a plain /signin.
                var redirectToLogin = options.Events.OnRedirectToLogin;
                options.Events.OnRedirectToLogin = context =>
                {
                    if (context.Request.Path == "/" && !context.Request.QueryString.HasValue)
                    {
                        // A home portal checks, without credentials, that SHIP's embed address ("/") may be framed by it
                        // (Dock §10), and the sign-in page never may. A request that doesn't say what it loads (no
                        // Sec-Fetch-Dest: that check, not a browser) gets the frameable sign-in button page instead.
                        var framing = context.HttpContext.RequestServices.GetRequiredService<Embedding.FrameAncestors>();
                        context.Response.Redirect(!context.Request.Headers.ContainsKey("Sec-Fetch-Dest") && framing.AllowsFraming
                            ? $"{Embedding.DockRoutes.LauncherPath}?{Embedding.DockRoutes.LauncherPageParameter}={Uri.EscapeDataString(SignInPath)}"
                            : SignInPath);
                        return Task.CompletedTask;
                    }

                    return redirectToLogin(context);
                };
                options.Events.OnValidatePrincipal = context =>
                {
                    // Bearer only (C30): a cookie that comes along is ignored, so the answer sets none and no session is touched
                    // but those named in the call.
                    if (string.Equals(context.Request.Path.Value?.TrimEnd('/'), Oidc.SessionActivityEndpoints.Path, StringComparison.OrdinalIgnoreCase))
                    {
                        context.RejectPrincipal();
                        return Task.CompletedTask;
                    }

                    var services = context.HttpContext.RequestServices;
                    var activity = services.GetRequiredService<SessionActivity>();
                    if (context.Principal is not { } user || !ShipSession.IsActive(user, activity, services.GetRequiredService<TimeProvider>()))
                    {
                        if (activity.WasSignedOut(context.Principal?.FindFirstValue(ShipClaims.PortalSession)))
                        {
                            SilentSignInMark.SignOut(context.HttpContext);
                        }

                        context.RejectPrincipal();
                        return context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    }

                    activity.Touch(user.FindFirstValue(ShipClaims.PortalSession));
                    return Task.CompletedTask;
                };
            });
        builder.Services.AddAuthorization();
        builder.Services.AddCascadingAuthenticationState();
    }

    public static void MapShipAuthentication(this WebApplication app)
    {
        // Activity is written to the session list once a minute; write what's left when the container stops.
        app.Lifetime.ApplicationStopping.Register(() => app.Services.GetRequiredService<SessionActivity>().Flush());
        app.MapPost("/auth/signin", SignInAsync);
        app.MapShipSecondFactor();
        app.MapShipSecureAccount();
        // No form fields are bound here, so the antiforgery check (which normally fails form binding) is done by hand.
        app.MapPost("/auth/signout", async (HttpContext context, SessionActivity activity, IAntiforgery antiforgery) =>
        {
            // Even for a stale form (which fails below): they asked to sign out.
            SilentSignInMark.SignOut(context);
            if (!await antiforgery.IsRequestValidAsync(context))
            {
                return Results.BadRequest();
            }

            // The page the button was on, so that page isn't sent to sign-in again (see SignInRedirect). The antiforgery
            // check has read the form already.
            var form = context.Request.HasFormContentType ? await context.Request.ReadFormAsync(context.RequestAborted) : null;
            // Ending the session tells each app it signed in to, with its sid only (never "all of the person's sessions",
            // which is for ending a whole account): an app it never signed in to, the home portal framing it included, isn't told.
            var portalSession = context.User.FindFirstValue(ShipClaims.PortalSession);
            activity.End(portalSession, form?[SignInRedirect.FormField]);
            // The browser's linked sign-ins go too, also when its session had already run out (nothing above took them):
            // signing in again mustn't bring their sids back to life. Only this browser has its chain's id.
            EndBrowserChain(context);
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            // A Dock surface signs out back to itself, where it offers its own sign-in (in its frame or SHIP's window).
            return Results.LocalRedirect(Embedding.DockRoutes.SurfaceOf(form?[SurfaceReturnField].ToString()) is { } surface
                ? Embedding.DockRoutes.SurfacePath(surface)
                : SignInPath);
        }).DisableAntiforgery();
    }

    /// <summary>
    /// Serves the signed-in user's photo as an image, so the profile page doesn't have to carry it through its Blazor
    /// connection (whose messages are limited to 32 KB).
    /// </summary>
    public static void MapShipProfilePhoto(this WebApplication app) =>
        app.MapGet("/me/photo", async (HttpContext context, BrokerClient broker) =>
        {
            var result = await broker.GetMyProfileAsync(context.User, context.RequestAborted);
            if (result.Value?.PhotoDataUrl is not { } dataUrl || !TryParseDataUrl(dataUrl, out var type, out var bytes))
            {
                return Results.NotFound();
            }

            // One URL for whoever is signed in, so never let the browser reuse it after a different user signs in.
            context.Response.Headers.CacheControl = "no-store";
            return Results.File(bytes, type);
        }).RequireAuthorization();

    internal static bool TryParseDataUrl(string dataUrl, out string contentType, out byte[] bytes)
    {
        contentType = string.Empty;
        bytes = [];
        const string marker = ";base64,";
        var split = dataUrl.IndexOf(marker, StringComparison.Ordinal);
        if (!dataUrl.StartsWith("data:image/", StringComparison.Ordinal) || split < 0)
        {
            return false;
        }

        contentType = dataUrl[5..split];
        try
        {
            bytes = Convert.FromBase64String(dataUrl[(split + marker.Length)..]);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>
    /// For components that learn from the broker that the session is no longer valid (broker restarted, account
    /// disabled): ends it server-side, so the next request clears the cookie, and sends the user to sign in.
    /// </summary>
    /// <remarks>
    /// The apps the session signed in to aren't told: the broker's answer is the same for a ticket that simply ran out (a page
    /// left open past 8 hours) or whose key was rotated twice as for a disabled account, and an ordinary expiry mustn't sign
    /// people out of their apps. A disabled account is caught by the app's own next check with SHIP, and SHIP's own ways of
    /// ending an account's sessions (an admin, a reset, "Wasn't me") tell them.
    /// </remarks>
    public static void EndRejectedSession(ClaimsPrincipal user, SessionActivity activity, NavigationManager navigation)
    {
        activity.End(user.FindFirstValue(ShipClaims.PortalSession), tellApps: false);
        navigation.NavigateTo(SignInPage(BrokerErrorCodes.InvalidSession, "/"), forceLoad: true);
    }

    private static readonly TimeSpan SessionTicketLifetime = TimeSpan.FromHours(8);

    private static async Task<IResult> SignInAsync(
        [FromForm] string? username,
        [FromForm] string? password,
        [FromForm] string? returnUrl,
        [FromForm] string? botCheck,
        [FromForm] string? botCheckSolution,
        HttpContext context,
        BrokerClient broker,
        PasswordAttemptLimiter limiter,
        BotCheckService botChecks)
    {
        var target = SafeReturnUrl(returnUrl);
        var client = context.Connection.RemoteIpAddress?.ToString();
        if (!limiter.TryAcquire(client))
        {
            return Results.LocalRedirect(SignInPage(BrokerErrorCodes.Throttled, target));
        }

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
        {
            return Results.LocalRedirect(SignInPage("missing", target));
        }

        // After recent failures from this address or for this username, a sign-in without a solved bot check gets the same
        // answer as a wrong password, before the broker is asked, whatever the account.
        if (!await botChecks.AdmitsPasswordTryAsync(
                client, username, () => Task.FromResult<BotCheckProof?>(new BotCheckProof(botCheck, botCheckSolution)), context.RequestAborted))
        {
            return Results.LocalRedirect(SignInPage(BrokerErrorCodes.InvalidCredentials, target) + CheckFlag);
        }

        var portalSessionId = NewPortalSessionId();
        var provedAt = context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
        var result = await broker.SignInWithPasswordAsync(username, password, portalSessionId, context.RequestAborted);
        if (result.Value is not { } signIn)
        {
            if (result.ErrorCode is BrokerErrorCodes.InvalidCredentials or BrokerErrorCodes.Throttled)
            {
                botChecks.SignInFailed(client, username);
            }

            // The broker only says "must change" after the current password checked out, so offering the change page
            // with the username filled in reveals nothing new.
            var page = SignInPage(result.ErrorCode, target);
            if (result.ErrorCode == BrokerErrorCodes.PasswordChangeRequired)
            {
                page += $"&user={Uri.EscapeDataString(username.Trim())}";
            }
            else if (await botChecks.SignInNeedsCheckAsync(client, username, context.RequestAborted))
            {
                page += CheckFlag;
            }

            return Results.LocalRedirect(page);
        }

        botChecks.SignedIn(username);
        return await SecondFactorSignIn.FinishAsync(context, signIn, portalSessionId, target, SignInMethods.Password, provedAt);
    }

    /// <summary>
    /// C30 §2: links this sign-in to the browser's earlier ones by the same person, so their <c>sid</c>s aren't signed out of the
    /// apps that got them; another person's earlier sign-ins in this browser end, and their apps are told.
    /// </summary>
    private static void LinkSignIn(HttpContext context, string portalSessionId, string accountSid, string account)
    {
        var services = context.RequestServices;
        var linked = services.GetRequiredService<SessionChains>().Link(
            context.Request.Cookies[SessionChains.CookieName], SessionActivity.IdOf(portalSessionId), accountSid, account);
        if (linked.Ended is { } other)
        {
            var activity = services.GetRequiredService<SessionActivity>();
            foreach (var member in other.Members)
            {
                activity.EndRecord(member.RecordId, tellApps: false);
            }

            services.GetRequiredService<Oidc.OidcBackchannelLogout>().EnqueueChain(other);
        }

        context.Response.Cookies.Append(SessionChains.CookieName, linked.BrowserId, new CookieOptions
        {
            HttpOnly = true,
            Secure = context.Request.IsHttps,
            SameSite = SameSiteMode.Lax,
            IsEssential = true,
            Path = "/",
            MaxAge = SessionChains.Lifetime,
        });
    }

    private static void EndBrowserChain(HttpContext context)
    {
        if (!context.Request.Cookies.TryGetValue(SessionChains.CookieName, out var browserId))
        {
            return;
        }

        var services = context.RequestServices;
        if (services.GetRequiredService<SessionChains>().TakeBrowser(browserId) is { } chain)
        {
            var activity = services.GetRequiredService<SessionActivity>();
            foreach (var member in chain.Members)
            {
                activity.EndRecord(member.RecordId, tellApps: false);
            }

            services.GetRequiredService<Oidc.OidcBackchannelLogout>().EnqueueChain(chain);
        }

        context.Response.Cookies.Delete(SessionChains.CookieName, new CookieOptions { Secure = context.Request.IsHttps, Path = "/", SameSite = SameSiteMode.Lax });
    }

    /// <summary>Tells the sign-in page to run the bot check before the next try (it can't know the username in advance).</summary>
    internal const string CheckFlag = "&check=1";

    /// <summary>
    /// Keeps the broker's ticket in the session cookie and starts tracking the session, however the user signed in, and lets
    /// the broker know when this browser is new for the account (<see cref="KnownBrowser"/>).
    /// </summary>
    /// <param name="method">How the user signed in (<see cref="SignInMethods"/>), shown in "Where you're signed in".</param>
    /// <param name="provedAt">When the sign-in's first step started.</param>
    /// <param name="returnUrl">Where the sign-in goes on to, as it was when the first step started.</param>
    /// <returns>False, with no session created, when the account's sessions were ended after <paramref name="provedAt"/>, or
    /// ever for a sign-in made without a click.</returns>
    internal static async Task<bool> CompleteSignInAsync(
        HttpContext context, Channel.SignInResult signIn, string portalSessionId, string method, DateTimeOffset provedAt, string returnUrl)
    {
        // Registered before the cookie is issued, so a sign-in the account's sessions were ended during gets no cookie at all.
        var address = context.Connection.RemoteIpAddress is { } ip ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString() : null;
        if (!context.RequestServices.GetRequiredService<SessionActivity>().Start(portalSessionId, new SessionDetails(
                signIn.Account.Sid,
                signIn.Account.SamAccountName,
                UserAgentText.Describe(context.Request.Headers.UserAgent.ToString()),
                address,
                signIn.AuthenticatorConfirmed ? SignInMethods.WithAuthenticator(method) : method,
                signIn.ExpiresAt,
                provedAt,
                context.Items.ContainsKey(SilentSignInMark.SilentItem))))
        {
            return false;
        }

        LinkSignIn(context, portalSessionId, signIn.Account.Sid, signIn.Account.SamAccountName);
        var identity = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.Name, signIn.Account.SamAccountName),
                new Claim(ClaimTypes.PrimarySid, signIn.Account.Sid),
                new Claim(ShipClaims.UserPrincipalName, signIn.Account.UserPrincipalName),
                new Claim(ShipClaims.DisplayName, signIn.Account.DisplayName),
                new Claim(ShipClaims.Ticket, signIn.Ticket),
                new Claim(ShipClaims.PortalSession, portalSessionId),
                new Claim(ShipClaims.TicketExpires, signIn.ExpiresAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)),
                .. ShipClaims.SignInFactClaims(signIn),
            ],
            CookieAuthenticationDefaults.AuthenticationScheme);
        if (Oidc.OidcReauthentication.DemandIn(returnUrl) is { } demand)
        {
            identity.AddClaim(new Claim(ShipClaims.SignedInFor, demand));
        }

        await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
        SilentSignInMark.SignedIn(context);
        Oidc.OidcSignedOutMark.Clear(context);
        // Kept at SHIP's own address after signing in here, unless this visit was on its way into an "Always open" portal.
        if (!context.Items.ContainsKey(SilentSignInMark.OnwardItem))
        {
            Embedding.OpenInPortal.KeepNextLoad(context, returnUrl);
        }

        await KnownBrowser.AfterSignInAsync(context, signIn, portalSessionId);
        return true;
    }

    /// <summary>A new, unguessable id for the browser session a sign-in will create.</summary>
    internal static string NewPortalSessionId() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    /// <summary>Only paths on this site, so a crafted link can't send someone elsewhere after signing in.</summary>
    internal static string SafeReturnUrl(string? value) =>
        !string.IsNullOrEmpty(value) && value[0] == '/' && !value.StartsWith("//", StringComparison.Ordinal) &&
        !value.Contains('\\', StringComparison.Ordinal) && !value.Any(char.IsControl)
            ? value
            : "/";

    internal static string SignInPage(string? error, string returnUrl) =>
        $"{SignInPath}?error={Uri.EscapeDataString(error ?? BrokerErrorCodes.BrokerError)}" +
        (returnUrl == "/" ? string.Empty : $"&returnUrl={Uri.EscapeDataString(returnUrl)}");
}
