using System.Buffers.Text;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>
/// The authorization code flow (S6): <c>/oidc/authorize</c>, where the person is at SHIP and the broker signs their ID
/// token, and <c>/oidc/token</c>, where the app proves itself and swaps the code for it. Code flow with PKCE S256 only. The
/// broker decides everything that matters (the app, its exact redirect URI, the hint, who may sign in, the token); the
/// portal keeps the code for a minute and the access token for five.
/// </summary>
internal static partial class OidcSignInEndpoints
{
    /// <summary>The longest address SHIP sends a post on to: with "GET " and the version it still fits the 8 KiB request line
    /// that Kestrel, and common proxies, take.</summary>
    internal const int MaxOnwardUrlLength = 8000;

    private const int MaxStateLength = 1024;
    private const int MaxFormBytes = 32 * 1024;

    // How old a sign-in made for a request may be when max_age is shorter (max_age=0): the way back takes a moment. Half the
    // 60 s skew apps allow (suite sign-in profile §2.2), leaving the rest for the code exchange and the app's clock.
    private const long ReturnAllowanceSeconds = 30;

    private const string NotThisSignIn = "That sign-in can't be used for this request, or too long passed after it. Start again from the app.";

    [GeneratedRegex("^[A-Za-z0-9_-]{43}$")]
    private static partial Regex Challenge();

    [GeneratedRegex("^[A-Za-z0-9._~-]{43,128}$")]
    private static partial Regex Verifier();

    public static async Task<IResult> AuthorizeAsync(
        HttpContext context, OidcIssuer issuer, BrokerClient broker, OidcGrants grants, OidcReauthentication reauthentication,
        OidcKeyCache cache, ILogger<OidcKeyCache> logger, RecoverySetupGate recoverySetup, OidcContinue proceed, SessionActivity sessions,
        OidcAccountApps accountApps)
    {
        NoStore(context);
        // The same gate as discovery, so the response's iss is never one the broker doesn't sign with.
        var (keys, status) = await OidcEndpoints.AgreedKeysAsync(issuer, cache, logger, context.RequestAborted);
        if (keys is null || issuer.Value is not { } iss)
        {
            return status == StatusCodes.Status503ServiceUnavailable
                ? Page(status, "SHIP can't check this sign-in right now. Try again in a moment.")
                : Results.NotFound();
        }

        if (await ReadAsync(context) is not { } parameters)
        {
            return Page(StatusCodes.Status400BadRequest, "This sign-in request can't be read.");
        }

        string? One(string name) => parameters.TryGetValue(name, out var values) && values.Count == 1 && values[0] is { Length: > 0 } value ? value : null;
        bool Repeated(string name) => parameters.TryGetValue(name, out var values) && values.Count > 1;

        // Until the app and its redirect URI check out, nothing is ever sent to that address.
        if (One("client_id") is not { } clientId || One("redirect_uri") is not { } redirectUri)
        {
            return Page(StatusCodes.Status400BadRequest, "This sign-in request doesn't say which app it's for, or where to go back to.");
        }

        var scopes = One("scope")?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [];
        var hint = One("id_token_hint");
        var check = await broker.CallAsync<OidcAuthorizeCheckResult>(OidcOperations.CheckAuthorize,
            new OidcAuthorizeCheckRequest(clientId, redirectUri, scopes.Length == 0 ? ["openid"] : scopes, hint), context.RequestAborted);
        var state = One("state") is { Length: <= MaxStateLength } givenState ? givenState : null;
        IResult Back(string error, string? description = null) => Redirect(redirectUri, iss, state, ("error", error), ("error_description", description));
        switch (check.ErrorCode)
        {
            case null:
                break;
            case OidcErrorCodes.InvalidScope:
                return Back("invalid_scope", "Ask for openid and only the scopes this app may have.");
            case OidcErrorCodes.InvalidHint:
                return Back("invalid_request", "The id_token_hint isn't an ID token SHIP signed for this app.");
            case OidcErrorCodes.UnknownClient or OidcErrorCodes.InvalidRedirectUri or BrokerErrorCodes.InvalidRequest:
                return Page(StatusCodes.Status400BadRequest, "This app isn't registered with SHIP, or it asked to go back to an address it didn't register.");
            case OidcErrorCodes.Unavailable or OidcErrorCodes.NotConfigured:
                return Results.NotFound();
            default:
                return Page(StatusCodes.Status503ServiceUnavailable, "SHIP can't check this sign-in right now. Try again in a moment.");
        }

        // The redirect URI is the app's own from here on, so problems go back to it.
        if (One("state") is { Length: > MaxStateLength } || Repeated("state") || Repeated("scope") || Repeated("nonce") || Repeated("prompt") ||
            Repeated("code_challenge") || Repeated("max_age") || Repeated("acr_values") || Repeated("id_token_hint") || Repeated("response_type"))
        {
            return Back("invalid_request", "A parameter is too long or given twice.");
        }

        if (One("response_type") != "code")
        {
            return Back("unsupported_response_type", "Only the code flow is supported.");
        }

        if (parameters.ContainsKey("request") || parameters.ContainsKey("request_uri"))
        {
            return Back(parameters.ContainsKey("request") ? "request_not_supported" : "request_uri_not_supported");
        }

        if (scopes.Length == 0)
        {
            return Back("invalid_scope", "Ask for the openid scope.");
        }

        var prompts = One("prompt")?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [];
        var nonce = One("nonce");
        long? maxAge = One("max_age") is { } maxAgeText ? long.TryParse(maxAgeText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seconds) ? seconds : -1 : null;
        string[] acr = One("acr_values")?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [];
        if (nonce is not { Length: <= OidcIdTokenRequest.MaxNonceLength } || nonce.Any(char.IsControl) ||
            One("code_challenge") is not { } challenge || !Challenge().IsMatch(challenge) || One("code_challenge_method") != "S256" ||
            prompts.Any(prompt => prompt is not ("none" or "login" or "consent" or "select_account")) || (prompts.Contains("none") && prompts.Length > 1) ||
            maxAge is < 0 || acr.Length > OidcIdTokenRequest.MaxAcrValues || (One("response_mode") is { } mode && mode != "query"))
        {
            return Back("invalid_request", "Send a nonce, a PKCE S256 code_challenge, and valid prompt, max_age and acr_values.");
        }

        var promptNone = prompts.Contains("none");
        // Rule 1 of the suite profile's renewal: a silent request must say whose session it expects.
        if (promptNone && hint is null)
        {
            return Back("invalid_request", "prompt=none needs an id_token_hint.");
        }

        // SHIP's session cookie is SameSite=Lax, so another site's form post arrives without it. The post is checked like any
        // request, then goes on as SHIP's own GET with the same parameters, which brings the cookie: only there is it decided
        // who's signed in.
        if (HttpMethods.IsPost(context.Request.Method))
        {
            var onward = AuthorizeUrl(parameters);
            return onward.Length <= MaxOnwardUrlLength
                ? OnwardPage(context.Request.PathBase + onward, "Signing in", "Continuing your sign-in.")
                : Back("invalid_request", "The request is too long. Send shorter parameters.");
        }

        // These ask for a new sign-in, however new the session already is.
        var mustSignIn = prompts.Contains("login") || maxAge == 0;
        var fingerprint = OidcReauthentication.Fingerprint(parameters);
        // Back from signing in: never sent there again, whatever the parameter turns out to prove.
        var returning = parameters.ContainsKey(OidcReauthentication.Parameter);
        string SignInAgain() => ShipAuthentication.SignInPage(
            AdminErrorCodes.ReauthenticationRequired, ReturnUrl(parameters, reauthentication.Ask(fingerprint)));

        if (context.User.Identity?.IsAuthenticated != true)
        {
            return promptNone ? Back("login_required")
                : Results.Redirect(mustSignIn ? SignInAgain() : $"{ShipAuthentication.SignInPath}?returnUrl={Uri.EscapeDataString(ReturnUrl(parameters, demand: null))}");
        }

        var proof = One(OidcReauthentication.Parameter) is { } demand ? reauthentication.Check(context.User, demand, fingerprint) : null;
        if (mustSignIn && !promptNone && proof is null)
        {
            return returning ? Back("login_required", NotThisSignIn) : Results.Redirect(SignInAgain());
        }

        // Someone who has to set up password recovery first does that before reaching an app: a silent request is told so, and
        // any other goes to the page and comes back. Not between a new sign-in and its answer, which would spend the proof.
        if (proof is null && recoverySetup.IsHeld(context.User.FindFirst(ShipClaims.PortalSession)?.Value) &&
            (await recoverySetup.StatusAsync(ShipClaims.ToSessionRequest(context.User), context.RequestAborted)).Due)
        {
            return promptNone ? Back("interaction_required")
                : Results.Redirect(context.Request.PathBase + RecoverySetupGate.PageFor(ReturnUrl(parameters, demand: null)));
        }

        // After a sign-out from this browser, an app never signs the person straight back in (OidcSignedOutMark): the Continue
        // page asks first, and a silent request is told interaction_required, but only once the broker would sign it in (below),
        // so a disabled account or an outage still gets its own answer first, as the suite's sign-in profile orders them.
        var afterSignOut = OidcSignedOutMark.IsSet(context) && proof is null;

        // The app wants the person asked. Signing in again for this request already picked the account.
        if ((prompts.Contains("consent") || ((prompts.Contains("select_account") || (afterSignOut && !promptNone)) && proof is null)) &&
            !proceed.Check(context.User, One(OidcContinue.Parameter), fingerprint))
        {
            var page = QueryHelpers.AddQueryString(OidcContinue.PagePath, "request", ReturnUrl(parameters, proof is null ? null : One(OidcReauthentication.Parameter)));
            return page.Length <= MaxOnwardUrlLength
                ? Results.LocalRedirect(page)
                : Back("invalid_request", "The request is too long. Send shorter parameters.");
        }

        // Two separate bounds on how old the authentication may be. Where a new one is asked for, it's newer than the demand.
        // And max_age holds as for any session, however long the person takes to come back (with room for the way back).
        var recent = proof is not null && maxAge is { } asked ? Math.Max(asked, ReturnAllowanceSeconds) : maxAge;
        var brokerMaxAge = proof is not null && mustSignIn ? Math.Min(proof.Age, recent ?? proof.Age) : recent;
        var signed = await broker.CallAsync<OidcIdTokenResult>(OidcOperations.SignIdToken, new OidcIdTokenRequest(
            ShipClaims.ToSessionRequest(context.User), clientId, redirectUri, scopes, nonce,
            brokerMaxAge, acr.Length == 0 ? null : acr, hint, proof is not null && mustSignIn ? proof.Age : null), context.RequestAborted);
        if (signed.Value is not { } token)
        {
            return signed.ErrorCode switch
            {
                BrokerErrorCodes.InvalidSession or OidcErrorCodes.LoginRequired or OidcErrorCodes.InteractionRequired when !promptNone && !returning =>
                    Results.Redirect(SignInAgain()),
                BrokerErrorCodes.InvalidSession or OidcErrorCodes.LoginRequired => Back("login_required", returning ? NotThisSignIn : null),
                OidcErrorCodes.InteractionRequired => promptNone
                    ? Back("interaction_required")
                    : Back("access_denied", "This app needs a second factor. Set up an authenticator app in SHIP, then try again."),
                OidcErrorCodes.AccessDenied => Back("access_denied"),
                OidcErrorCodes.InvalidHint or BrokerErrorCodes.InvalidRequest => Back("invalid_request"),
                OidcErrorCodes.InvalidScope => Back("invalid_scope"),
                OidcErrorCodes.UnknownClient or OidcErrorCodes.InvalidRedirectUri =>
                    Page(StatusCodes.Status400BadRequest, "This app isn't registered with SHIP, or it asked to go back to an address it didn't register."),
                _ => Back("temporarily_unavailable"),
            };
        }

        var (subject, tokenIssuer) = Claims(token.IdToken);
        // The broker's issuer can change within the key cache's minute: never answer as one issuer with another's token.
        if (tokenIssuer is not null && tokenIssuer != iss)
        {
            return Results.NotFound();
        }

        if (proof is not null && !reauthentication.Use(proof))
        {
            return Back("login_required");
        }

        if (subject is null || tokenIssuer is null)
        {
            return Back("temporarily_unavailable");
        }

        // Would be signed in now, but the person signed out in this browser: never silently (see afterSignOut above), no code.
        if (afterSignOut && promptNone)
        {
            return Back("interaction_required");
        }

        // Recorded before the app gets anything, so it's told when this session ends (back-channel logout). A session that
        // ended meanwhile (signed out in another tab, by an admin), or a list that couldn't be saved, gives the app nothing:
        // nothing would tell it.
        switch (sessions.AddOidcClient(context.User.FindFirstValue(ShipClaims.PortalSession), clientId))
        {
            case SessionActivity.OidcClientRecord.SessionEnded:
                return Back("login_required");
            case SessionActivity.OidcClientRecord.NotSaved:
                return Back("temporarily_unavailable");
        }

        // The linked sign-ins too (C30 §2): a chain that couldn't be saved wouldn't tell the app after a restart.
        if (!context.RequestServices.GetRequiredService<SessionChains>().AddClient(SessionActivity.IdOf(context.User.FindFirstValue(ShipClaims.PortalSession)!), clientId))
        {
            return Back("temporarily_unavailable");
        }

        // Kept for an account-wide end too (reaching the app after the session went idle): saved before the app gets its code.
        if (!accountApps.Remember(context.User.FindFirstValue(ClaimTypes.PrimarySid), context.User.Identity?.Name, subject, clientId))
        {
            return Back("temporarily_unavailable");
        }

        // Bound to this session: a code whose session ends before the app redeems it is refused (the app may already have
        // been told the session ended).
        var session = SessionActivity.IdOf(context.User.FindFirstValue(ShipClaims.PortalSession)!);
        var code = grants.IssueCode(expires => new OidcCodeGrant(clientId, redirectUri, challenge, token.IdToken, subject, scopes, expires, token.UserInfoProof, session));
        if (code is null)
        {
            return Back("temporarily_unavailable");
        }

        OidcSignedOutMark.Clear(context);
        return Redirect(redirectUri, iss, state, ("code", code));
    }

    public static async Task<IResult> TokenAsync(
        HttpContext context, OidcIssuer issuer, BrokerClient broker, OidcGrants grants, OidcKeyCache cache, OidcFeedTokenLimiter feedLimiter, ILogger<OidcKeyCache> logger,
        SessionActivity sessions)
    {
        NoStore(context);
        context.Response.Headers.Pragma = "no-cache";
        var (keys, status) = await OidcEndpoints.AgreedKeysAsync(issuer, cache, logger, context.RequestAborted);
        if (keys is null)
        {
            return status == StatusCodes.Status503ServiceUnavailable ? Error("temporarily_unavailable", status) : Results.NotFound();
        }

        if (await ReadFormAsync(context) is not { } form)
        {
            return Error("invalid_request");
        }

        string? One(string name) => form.TryGetValue(name, out var values) && values.Count == 1 && values[0] is { Length: > 0 } value ? value : null;
        if (form.Keys.Any(key => form[key].Count > 1))
        {
            return Error("invalid_request");
        }

        if (One("grant_type") is not { } grantType)
        {
            return Error("invalid_request");
        }

        if (grantType == "client_credentials")
        {
            return await FeedTokenAsync(context, form, broker, grants, feedLimiter);
        }

        if (grantType != "authorization_code")
        {
            return Error("unsupported_grant_type");
        }

        var basic = Basic(context.Request.Headers.Authorization);
        if ((basic is not null && (form.ContainsKey("client_secret") || (One("client_id") is { } formId && formId != basic.Value.ClientId))) ||
            One("code") is not { } code || One("redirect_uri") is not { } redirectUri || One("code_verifier") is not { } verifier)
        {
            return Error("invalid_request");
        }

        if ((basic ?? (One("client_id") is { } id && One("client_secret") is { } secret ? (id, secret) : null)) is not { } client)
        {
            return InvalidClient(context, basic is not null);
        }

        // Only a live code reaches the broker, so the endpoint can't be used to make it hash secrets for anyone.
        if (grants.FindCode(code) is null)
        {
            return Error("invalid_grant");
        }

        var authenticated = await broker.CallAsync<OidcClientAuthenticateResult>(OidcOperations.AuthenticateClient,
            new OidcClientAuthenticateRequest(client.ClientId, client.Secret), context.RequestAborted);
        if (authenticated.Value is null)
        {
            return authenticated.ErrorCode is OidcErrorCodes.InvalidClient or BrokerErrorCodes.InvalidRequest
                ? InvalidClient(context, basic is not null)
                : Error("temporarily_unavailable", StatusCodes.Status503ServiceUnavailable);
        }

        if (grants.TakeCode(code) is not { } grant || grant.ClientId != client.ClientId || grant.RedirectUri != redirectUri || !Verifier().IsMatch(verifier) ||
            !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))), Encoding.ASCII.GetBytes(grant.CodeChallenge)) ||
            grant.Session is not { } session || !sessions.IsActiveRecord(session))
        {
            return Error("invalid_grant");
        }

        if (grants.IssueAccessToken(expires => new OidcAccessGrant(grant.ClientId, grant.Subject, grant.Scopes, expires, grant.UserInfoProof)) is not { } accessToken)
        {
            return Error("temporarily_unavailable", StatusCodes.Status503ServiceUnavailable);
        }

        return Results.Json(new JsonObject
        {
            ["access_token"] = accessToken,
            ["token_type"] = "Bearer",
            ["expires_in"] = (long)OidcGrants.AccessTokenLifetime.TotalSeconds,
            ["id_token"] = grant.IdToken,
            ["scope"] = string.Join(' ', grant.Scopes),
        });
    }

    /// <summary>
    /// The client credentials grant, for the one scope it has: <c>ship.directory.read</c> (docs/directory-feed.md). The app
    /// authenticates as for the code flow; the broker checks the secret and that an admin turned the feed on for it, and gives the
    /// proof that goes with the token. The token is for the feed only (no id token, no refresh token), and stays on the app's server.
    /// </summary>
    private static async Task<IResult> FeedTokenAsync(HttpContext context, IFormCollection form, BrokerClient broker, OidcGrants grants, OidcFeedTokenLimiter limiter)
    {
        string? One(string name) => form.TryGetValue(name, out var values) && values.Count == 1 && values[0] is { Length: > 0 } value ? value : null;
        var basic = Basic(context.Request.Headers.Authorization);
        if ((basic is not null && (form.ContainsKey("client_secret") || (One("client_id") is { } formId && formId != basic.Value.ClientId))) ||
            form.ContainsKey("code") || form.ContainsKey("redirect_uri") || form.ContainsKey("code_verifier"))
        {
            return Error("invalid_request");
        }

        if ((basic ?? (One("client_id") is { } id && One("client_secret") is { } secret ? (id, secret) : null)) is not { } client ||
            client.ClientId.Length > 64)
        {
            return InvalidClient(context, basic is not null);
        }

        // Bounded per caller address (and in all), so the endpoint can't be used to make the broker hash secrets without end; a
        // caller without the secret never uses up the app's own budget.
        if (limiter.TryTake(context.Connection.RemoteIpAddress, client.ClientId, client.Secret) is not { } attempt)
        {
            context.Response.Headers.RetryAfter = "60";
            return Error("temporarily_unavailable", StatusCodes.Status429TooManyRequests);
        }

        // One scope per token: the directory feed's, or session activity's (C30).
        var activity = One("scope") == OidcGrantScopes.SessionActivity;
        var authorized = await broker.CallAsync<OidcFeedAuthorizeResult>(OidcOperations.AuthorizeFeed,
            new OidcFeedAuthorizeRequest(client.ClientId, client.Secret, activity ? OidcGrantScopes.SessionActivity : null), context.RequestAborted);
        if (authorized.Value is not { } proof)
        {
            // Only an answer about the client, its secret or its feed counts as a failed try. An app whose feed was turned off
            // loses its proven secret too, or one retrying in a loop would never be limited.
            if (authorized.ErrorCode is OidcErrorCodes.InvalidClient or BrokerErrorCodes.InvalidRequest or OidcErrorCodes.FeedNotAllowed or
                OidcErrorCodes.SessionActivityNotAllowed)
            {
                limiter.Refused(attempt);
            }
            else
            {
                limiter.NotJudged(attempt);
            }

            return authorized.ErrorCode switch
            {
                OidcErrorCodes.InvalidClient or BrokerErrorCodes.InvalidRequest => InvalidClient(context, basic is not null),
                OidcErrorCodes.FeedNotAllowed or OidcErrorCodes.SessionActivityNotAllowed => Error("unauthorized_client"),
                OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable => Results.NotFound(),
                _ => Error("temporarily_unavailable", StatusCodes.Status503ServiceUnavailable),
            };
        }

        limiter.Succeeded(attempt);
        if (!activity && One("scope") != OidcAccessGrant.FeedScope)
        {
            return Error("invalid_scope");
        }

        var scope = activity ? OidcGrantScopes.SessionActivity : OidcAccessGrant.FeedScope;
        string[] scopes = [scope];
        var audience = activity ? OidcAccessGrant.SessionActivityAudience : OidcAccessGrant.FeedAudience;
        if (grants.IssueAccessToken(expires => new OidcAccessGrant(proof.ClientId, string.Empty, scopes, expires, proof.Proof, audience)) is not { } accessToken)
        {
            return Error("temporarily_unavailable", StatusCodes.Status503ServiceUnavailable);
        }

        return Results.Json(new JsonObject
        {
            ["access_token"] = accessToken,
            ["token_type"] = "Bearer",
            ["expires_in"] = (long)OidcGrants.AccessTokenLifetime.TotalSeconds,
            ["scope"] = scope,
        });
    }

    private static async Task<Dictionary<string, StringValues>?> ReadAsync(HttpContext context)
    {
        if (HttpMethods.IsGet(context.Request.Method))
        {
            return context.Request.Query.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        }

        return await ReadFormAsync(context) is { } form
            ? form.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal)
            : null;
    }

    // The posted form, or null when it isn't one or is over MaxFormBytes. Counted while it's read, as a chunked or
    // streamed body has no Content-Length to go by. Sign-out reads its posts the same way.
    internal static async Task<IFormCollection?> ReadFormAsync(HttpContext context)
    {
        var request = context.Request;
        if (!request.HasFormContentType || request.ContentLength > MaxFormBytes)
        {
            return null;
        }

        var body = new MemoryStream();
        var buffer = new byte[4096];
        int read;
        while ((read = await request.Body.ReadAsync(buffer, context.RequestAborted)) > 0)
        {
            if (body.Length + read > MaxFormBytes)
            {
                return null;
            }

            body.Write(buffer, 0, read);
        }

        if (body.Length == 0)
        {
            return null;
        }

        body.Position = 0;
        request.Body = body;
        try
        {
            return await request.ReadFormAsync(context.RequestAborted);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            return null;
        }
    }

    // The request again as a GET on SHIP, to come back to after signing in.
    private static string ReturnUrl(Dictionary<string, StringValues> parameters, string? demand) =>
        AuthorizeUrl(parameters.Where(pair => !OidcReauthentication.IsOwnParameter(pair.Key))
            .Concat(demand is null ? [] : [KeyValuePair.Create(OidcReauthentication.Parameter, new StringValues(demand))]));

    private static string AuthorizeUrl(IEnumerable<KeyValuePair<string, StringValues>> parameters) =>
        OidcEndpoints.AuthorizePath + QueryString.Create(parameters.SelectMany(pair => pair.Value.Select(value => KeyValuePair.Create(pair.Key, value)))).Value;

    private static IResult Redirect(string redirectUri, string issuer, string? state, params (string Name, string? Value)[] values)
    {
        var parameters = values.Where(value => value.Value is not null).Select(value => new KeyValuePair<string, string?>(value.Name, value.Value)).ToList();
        if (state is not null)
        {
            parameters.Add(new("state", state));
        }

        // RFC 9207: says which provider answered, so an app talking to several can't be tricked into mixing them up.
        parameters.Add(new("iss", issuer));
        return OnwardPage(QueryHelpers.AddQueryString(redirectUri, parameters), "Back to the app", "Taking you back to the app.");
    }

    /// <summary>
    /// The way back to the app: a page that goes on by itself, not a redirect, as Sign in with Microsoft does. This request is
    /// often the end of a redirect chain that started with the sign-in form's post, and browsers hold such a chain to the
    /// sign-in page's CSP form-action, which stays SHIP alone. So SHIP's CSP is never widened, not even for the app's own
    /// address, which the broker checked exactly. No script: a refresh, and a link in case it doesn't go. An app's posts to
    /// authorize and sign-out also go on to SHIP itself this way, so the next request is SHIP's own and brings its cookie.
    /// </summary>
    internal static IResult OnwardPage(string url, string title, string message)
    {
        var encoded = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(url);
        return Results.Content($$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <meta name="color-scheme" content="light dark" />
                <meta name="referrer" content="no-referrer" />
                <meta http-equiv="refresh" content="0;url={{encoded}}" />
                <title>{{title}}</title>
            </head>
            <body>
                <p>{{message}} If nothing happens, <a href="{{encoded}}">continue</a>.</p>
            </body>
            </html>
            """, "text/html; charset=utf-8");
    }

    /// <summary>
    /// <see cref="OnwardPage"/> that keeps the address's #fragment (wwwroot/js/onward.js), with the refresh only without script,
    /// so the two never race. For a local <paramref name="url"/> only.
    /// </summary>
    internal static IResult OnwardKeepingFragment(HttpContext context, string url, string title, string message)
    {
        var encoded = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(url);
        var script = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(Hosting.PortalAssets.Url(context, "js/onward.js"));
        return Results.Content($$"""
            <!DOCTYPE html>
            <html lang="en" data-ship-onward="{{encoded}}">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <meta name="color-scheme" content="light dark" />
                <meta name="referrer" content="no-referrer" />
                <noscript><meta http-equiv="refresh" content="0;url={{encoded}}" /></noscript>
                <script src="{{script}}"></script>
                <title>{{title}}</title>
            </head>
            <body>
                <p>{{message}} If nothing happens, <a href="{{encoded}}">continue</a>.</p>
            </body>
            </html>
            """, "text/html; charset=utf-8");
    }

    private static (string? Subject, string? Issuer) Claims(string idToken)
    {
        try
        {
            var claims = JsonNode.Parse(Base64Url.DecodeFromChars(idToken.Split('.')[1]));
            return (claims?["sub"]?.GetValue<string>(), claims?["iss"]?.GetValue<string>());
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException or IndexOutOfRangeException)
        {
            return (null, null);
        }
    }

    private static (string ClientId, string Secret)? Basic(StringValues header)
    {
        if (header.Count != 1 || header[0] is not { } value || !value.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        try
        {
            var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(value[6..].Trim()));
            var colon = decoded.IndexOf(':', StringComparison.Ordinal);
            // RFC 6749 §2.3.1: both parts are form-urlencoded before they're joined.
            return colon > 0 ? (Uri.UnescapeDataString(decoded[..colon].Replace('+', ' ')), Uri.UnescapeDataString(decoded[(colon + 1)..].Replace('+', ' '))) : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static IResult InvalidClient(HttpContext context, bool basic)
    {
        if (basic)
        {
            context.Response.Headers.WWWAuthenticate = "Basic realm=\"SHIP\"";
        }

        return Error("invalid_client", StatusCodes.Status401Unauthorized);
    }

    private static IResult Error(string error, int status = StatusCodes.Status400BadRequest) =>
        Results.Json(new JsonObject { ["error"] = error }, statusCode: status);

    private static IResult Page(int status, string message) => Results.Text(message, "text/plain; charset=utf-8", statusCode: status);

    private static void NoStore(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }
    }
}
