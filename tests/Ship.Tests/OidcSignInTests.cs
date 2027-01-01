using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Oidc;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>Signing in to an app with SHIP: the authorization code flow with PKCE, through the portal and the broker.</summary>
public class OidcSignInTests
{
    private const string Issuer = "https://ship.example.test";
    private const string Callback = "https://home.example.test/auth/callback";
    private const string Secret = "the-homeport-client-secret-for-tests-only-0123";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;
    private static readonly Guid JordanGuid = Guid.Parse("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11");

    private readonly string _verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static string ChallengeFor(string verifier) => Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private static async Task<PortalWithBroker> StartAsync(
        TimeProvider? time = null, string brokerIssuer = Issuer, Action<IServiceCollection>? brokerServices = null, Dictionary<string, string?>? extraPolicy = null,
        Func<IBrokerRequestHandler, IBrokerRequestHandler>? wrapBroker = null)
    {
        var policy = new Dictionary<string, string?>
        {
            ["OidcClients:Issuer"] = brokerIssuer,
            ["OidcClients:Clients:0:ClientId"] = "homeport",
            ["OidcClients:Clients:0:Name"] = "HomePort",
            ["OidcClients:Clients:0:RedirectUris:0"] = Callback,
            ["OidcClients:Clients:0:AllowedGroups:0"] = "everyone",
            ["OidcClients:Clients:0:ClientSecretHash"] = OidcClientSecrets.Hash(Secret),
        };
        foreach (var (key, value) in extraPolicy ?? [])
        {
            policy[key] = value;
        }

        var portal = await PortalWithBroker.StartAsync(
            wrapBroker: wrapBroker,
            portalTime: time,
            policy: policy,
            brokerServices: services =>
            {
                services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore());
                brokerServices?.Invoke(services);
            },
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer))
            {
                TestServices = time is null ? null : services => services.AddSingleton(time),
            });
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid });
        return portal;
    }

    private static async Task<HttpClient> SignedInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private string Authorize(string? extra = null, string redirectUri = Callback) =>
        QueryHelpers.AddQueryString(OidcEndpoints.AuthorizePath, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = "homeport",
            ["redirect_uri"] = redirectUri,
            ["scope"] = "openid email",
            ["state"] = "state-1",
            ["nonce"] = "nonce-1",
            ["code_challenge"] = ChallengeFor(_verifier),
            ["code_challenge_method"] = "S256",
        }) + extra;

    // Where SHIP sends the browser back to the app: a same-origin page that refreshes there (never a redirect, see below).
    private static string BackToApp(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(response.Headers.Location);
        var page = response.Content.ReadAsStringAsync(Ct).GetAwaiter().GetResult();
        var refresh = Regex.Match(page, "<meta http-equiv=\"refresh\" content=\"0;url=([^\"]+)\" />");
        Assert.True(refresh.Success, page);
        return WebUtility.HtmlDecode(refresh.Groups[1].Value);
    }

    private static Dictionary<string, string> Query(HttpResponseMessage response) =>
        QueryHelpers.ParseQuery(new Uri(BackToApp(response)).Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

    private static async Task<HttpResponseMessage> TokenAsync(HttpClient client, string code, string verifier, string secret = Secret, string redirectUri = Callback)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = redirectUri, ["code_verifier"] = verifier,
            }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"homeport:{secret}")));
        return await client.SendAsync(request, Ct);
    }

    private async Task<(string Code, HttpClient Browser)> CodeAsync(PortalWithBroker portal)
    {
        var browser = await SignedInAsync(portal);
        using var response = await browser.GetAsync(new Uri(Authorize(), UriKind.Relative), Ct);
        Assert.StartsWith(Callback + "?", BackToApp(response), StringComparison.Ordinal);
        var query = Query(response);
        Assert.Equal(("state-1", Issuer), (query["state"], query["iss"]));
        return (query["code"], browser);
    }

    private static Dictionary<string, string?> RecoveryRequired(int skips) => new()
    {
        ["Recovery:Enabled"] = "true",
        ["Recovery:EmailCode"] = "Off",
        ["Recovery:SecurityQuestions"] = "Required",
        ["Recovery:RequireSetup"] = "true",
        ["Recovery:SetupSkips"] = skips.ToString(System.Globalization.CultureInfo.InvariantCulture),
        ["SecurityQuestions:Enabled"] = "true",
    };

    [Fact]
    public async Task A_session_held_for_recovery_set_up_answers_a_silent_request_and_goes_to_the_page_otherwise()
    {
        await using var portal = await StartAsync(extraPolicy: RecoveryRequired(skips: 1));
        // One skip: the first sign-in isn't held, so it can get the ID token a silent request needs.
        var (code, first) = await CodeAsync(portal);
        using var app = portal.Factory.CreateClient();
        using var token = await TokenAsync(app, code, _verifier);
        var idToken = JsonNode.Parse(await token.Content.ReadAsStringAsync(Ct))!["id_token"]!.GetValue<string>();
        var page = await first.GetStringAsync(new Uri("/recovery-setup?returnUrl=%2F", UriKind.Relative), Ct);
        using var skipped = await RecoverySetupPortalTests.PostFormAsync(first, page, "/auth/recovery-setup/skip", "/");

        using var held = await SignedInAsync(portal);
        using var silent = await held.GetAsync(new Uri(Authorize($"&prompt=none&id_token_hint={idToken}"), UriKind.Relative), Ct);
        Assert.Equal("interaction_required", Query(silent)["error"]);
        using var shown = await held.GetAsync(new Uri(Authorize(), UriKind.Relative), Ct);
        Assert.StartsWith("/recovery-setup?returnUrl=%2Foidc%2Fauthorize", shown.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_sign_in_an_app_asked_for_is_not_stopped_for_recovery_set_up()
    {
        await using var portal = await StartAsync(extraPolicy: RecoveryRequired(skips: 0));
        using var browser = await SignedInAsync(portal);
        using var asked = await browser.GetAsync(new Uri(Authorize("&prompt=login"), UriKind.Relative), Ct);
        var signIn = asked.Headers.Location!.OriginalString;
        var returnUrl = QueryHelpers.ParseQuery(signIn[signIn.IndexOf('?', StringComparison.Ordinal)..])["returnUrl"].ToString();

        using var signedIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, returnUrl);
        Assert.Equal(returnUrl, signedIn.Headers.Location?.OriginalString);
        using var answered = await browser.GetAsync(new Uri(returnUrl, UriKind.Relative), Ct);
        Assert.True(Query(answered).ContainsKey("code"));
    }

    [Fact]
    public async Task A_signed_in_person_gets_a_code_the_app_swaps_once_for_a_signed_id_token()
    {
        await using var portal = await StartAsync();
        var (code, browser) = await CodeAsync(portal);
        using var app = portal.Factory.CreateClient();

        using var response = await TokenAsync(app, code, _verifier);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!;
        using var again = await TokenAsync(app, code, _verifier);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal("Bearer", body["token_type"]!.GetValue<string>());
        Assert.Equal(300, body["expires_in"]!.GetValue<long>());
        Assert.Equal(43, body["access_token"]!.GetValue<string>().Length);
        var claims = JsonNode.Parse(Base64Url.DecodeFromChars(body["id_token"]!.GetValue<string>().Split('.')[1]))!;
        Assert.Equal((Issuer, JordanGuid.ToString("D"), "homeport", "nonce-1"),
            (claims["iss"]!.GetValue<string>(), claims["sub"]!.GetValue<string>(), claims["aud"]!.GetValue<string>(), claims["nonce"]!.GetValue<string>()));
        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
        Assert.Equal("invalid_grant", JsonNode.Parse(await again.Content.ReadAsStringAsync(Ct))!["error"]!.GetValue<string>());
        browser.Dispose();
    }

    [Fact]
    public async Task The_token_endpoint_refuses_a_wrong_secret_verifier_or_redirect_uri()
    {
        await using var portal = await StartAsync();
        using var app = portal.Factory.CreateClient();

        var (code, browser) = await CodeAsync(portal);
        using var wrongSecret = await TokenAsync(app, code, _verifier, secret: Secret + "x");
        using var wrongRedirect = await TokenAsync(app, code, _verifier, redirectUri: Callback + "/x");
        using var afterWrong = await TokenAsync(app, code, _verifier);
        var (code2, _) = await CodeAsync(portal);
        using var wrongVerifier = await TokenAsync(app, code2, Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)));
        using var unknown = await TokenAsync(app, "not-a-code", _verifier);

        Assert.Equal(HttpStatusCode.Unauthorized, wrongSecret.StatusCode);
        Assert.Equal("Basic realm=\"SHIP\"", wrongSecret.Headers.WwwAuthenticate.ToString());
        // A redirect URI that doesn't match uses the code up: it never works after a wrong try.
        Assert.Equal((HttpStatusCode.BadRequest, HttpStatusCode.BadRequest), (wrongRedirect.StatusCode, afterWrong.StatusCode));
        Assert.Equal(HttpStatusCode.BadRequest, wrongVerifier.StatusCode);
        Assert.Equal("invalid_grant", JsonNode.Parse(await unknown.Content.ReadAsStringAsync(Ct))!["error"]!.GetValue<string>());
        browser.Dispose();
    }

    [Fact]
    public async Task After_the_sign_in_form_the_way_back_to_the_app_is_a_page_and_the_csp_stays_ship_alone()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        var authorize = Authorize();

        // The sign-in form posts, SHIP redirects to /oidc/authorize, and that answers with a page, not a redirect to the app:
        // browsers hold a redirect chain that starts with a form post to the form page's form-action ('self').
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, authorize);
        Assert.Equal(authorize, signIn.Headers.Location?.OriginalString);
        using var response = await browser.GetAsync(signIn.Headers.Location, Ct);
        var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));

        Assert.StartsWith(Callback + "?code=", BackToApp(response), StringComparison.Ordinal);
        Assert.Contains("form-action 'self';", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("home.example.test", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("*", csp, StringComparison.Ordinal);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    [Theory]
    [InlineData("homeport", "https://evil.example/cb")]
    [InlineData("nobody", Callback)]
    public async Task An_unknown_app_or_redirect_uri_gets_a_page_never_a_redirect(string clientId, string redirectUri)
    {
        await using var portal = await StartAsync();
        using var browser = await SignedInAsync(portal);

        using var response = await browser.GetAsync(new Uri(Authorize(redirectUri: redirectUri).Replace("client_id=homeport", $"client_id={clientId}", StringComparison.Ordinal), UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task Without_a_session_people_sign_in_first_and_silent_requests_follow_the_renewal_rules()
    {
        await using var portal = await StartAsync();
        var (code, browser) = await CodeAsync(portal);
        using var app = portal.Factory.CreateClient();
        using var tokens = await TokenAsync(app, code, _verifier);
        var hint = JsonNode.Parse(await tokens.Content.ReadAsStringAsync(Ct))!["id_token"]!.GetValue<string>();
        using var stranger = portal.CreateBrowser();

        using var interactive = await stranger.GetAsync(new Uri(Authorize(), UriKind.Relative), Ct);
        using var noHint = await stranger.GetAsync(new Uri(Authorize("&prompt=none"), UriKind.Relative), Ct);
        using var badHint = await stranger.GetAsync(new Uri(Authorize("&prompt=none&id_token_hint=a.b.c"), UriKind.Relative), Ct);
        using var noSession = await stranger.GetAsync(new Uri(Authorize($"&prompt=none&id_token_hint={hint}"), UriKind.Relative), Ct);
        using var noMfa = await browser.GetAsync(new Uri(Authorize($"&prompt=none&acr_values=mfa&id_token_hint={hint}"), UriKind.Relative), Ct);
        using var renewed = await browser.GetAsync(new Uri(Authorize($"&prompt=none&id_token_hint={hint}"), UriKind.Relative), Ct);
        using var noPkce = await browser.GetAsync(new Uri(Authorize().Replace("code_challenge_method=S256", "code_challenge_method=plain", StringComparison.Ordinal), UriKind.Relative), Ct);

        Assert.StartsWith("/signin?returnUrl=%2Foidc%2Fauthorize%3F", interactive.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.Equal("invalid_request", Query(noHint)["error"]);
        Assert.Equal("invalid_request", Query(badHint)["error"]);
        Assert.Equal("login_required", Query(noSession)["error"]);
        Assert.Equal("interaction_required", Query(noMfa)["error"]);
        Assert.True(Query(renewed).ContainsKey("code"));
        Assert.Equal(("invalid_request", "state-1"), (Query(noPkce)["error"], Query(noPkce)["state"]));
        browser.Dispose();
    }

    // Where SHIP's "sign in again" redirect comes back to.
    private static string SignInAgainTo(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.OriginalString;
        Assert.StartsWith("/signin?error=", location, StringComparison.Ordinal);
        return QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["returnUrl"].ToString();
    }

    private static async Task<string> SignInToAsync(HttpClient browser, string returnUrl)
    {
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, returnUrl);
        Assert.Equal(returnUrl, signIn.Headers.Location?.OriginalString);
        return returnUrl;
    }

    private static Task<HttpResponseMessage> GetAsync(HttpClient browser, string url) => browser.GetAsync(new Uri(url, UriKind.Relative), Ct);

    [Theory]
    [InlineData("&prompt=login")]
    [InlineData("&max_age=0")]
    public async Task A_session_from_this_very_second_signs_in_again_and_the_new_sign_in_counts_later(string demand)
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await StartAsync(time);
        using var browser = await SignedInAsync(portal);

        using var first = await GetAsync(browser, Authorize(demand));
        var returnUrl = await SignInToAsync(browser, SignInAgainTo(first));
        time.Advance(TimeSpan.FromSeconds(20));
        using var back = await GetAsync(browser, returnUrl);
        using var reused = await GetAsync(browser, returnUrl);

        Assert.True(Query(back).ContainsKey("code"));
        Assert.Equal("login_required", Query(reused)["error"]);
    }

    [Theory]
    [InlineData("&max_age=0", 20, true)]
    [InlineData("&max_age=0", 60, false)]
    [InlineData("&max_age=60", 60, true)]
    [InlineData("&max_age=60", 300, false)]
    [InlineData("&prompt=login&max_age=60", 300, false)]
    [InlineData("&prompt=login", 300, true)]
    public async Task Coming_back_late_from_signing_in_again_is_held_to_max_age(string demand, int secondsAway, bool code)
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await StartAsync(time);
        using var browser = await SignedInAsync(portal);
        time.Advance(TimeSpan.FromMinutes(10));

        using var first = await GetAsync(browser, Authorize(demand));
        var returnUrl = await SignInToAsync(browser, SignInAgainTo(first));
        time.Advance(TimeSpan.FromSeconds(secondsAway));
        using var back = await GetAsync(browser, returnUrl);

        // Back to the app either way, never round to the sign-in page again.
        if (code)
        {
            Assert.True(Query(back).ContainsKey("code"));
        }
        else
        {
            Assert.Equal("login_required", Query(back)["error"]);
        }
    }

    [Theory]
    [InlineData("&prompt=login", 20L)]
    [InlineData("&max_age=0", 20L)]
    [InlineData("&max_age=60", null)]
    public async Task The_broker_is_told_how_long_ago_a_new_sign_in_was_demanded(string demand, long? signedInWithin)
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var recorder = new SignRequests();
        await using var portal = await StartAsync(time, wrapBroker: recorder.Wrap);
        using var browser = await SignedInAsync(portal);
        time.Advance(TimeSpan.FromMinutes(10));

        using var first = await GetAsync(browser, Authorize(demand));
        var returnUrl = await SignInToAsync(browser, SignInAgainTo(first));
        time.Advance(TimeSpan.FromSeconds(20));
        using var back = await GetAsync(browser, returnUrl);

        Assert.True(Query(back).ContainsKey("code"));
        var sent = recorder.Last!.SignedInWithin;
        if (signedInWithin is { } ago)
        {
            // Rounded up by up to a second.
            Assert.InRange(sent.GetValueOrDefault(), ago, ago + 1);
        }
        else
        {
            Assert.Null(sent);
        }
    }

    // Passes everything to the broker, keeping the last request to sign an ID token.
    private sealed class SignRequests : IBrokerRequestHandler
    {
        private IBrokerRequestHandler _broker = null!;

        public OidcIdTokenRequest? Last { get; private set; }

        public SignRequests Wrap(IBrokerRequestHandler broker)
        {
            _broker = broker;
            return this;
        }

        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            if (request.Operation == OidcOperations.SignIdToken)
            {
                Last = request.Payload!.Value.Deserialize<OidcIdTokenRequest>(ChannelProtocol.JsonOptions);
            }

            return _broker.HandleAsync(request, cancellationToken);
        }
    }

    [Theory]
    [InlineData("&prompt=login")]
    [InlineData("&max_age=0")]
    public async Task A_person_with_no_session_signs_in_once(string demand)
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();

        using var first = await GetAsync(browser, Authorize(demand));
        using var back = await GetAsync(browser, await SignInToAsync(browser, SignInAgainTo(first)));

        Assert.True(Query(back).ContainsKey("code"));
    }

    [Fact]
    public async Task A_made_up_or_borrowed_sign_in_proof_never_gets_a_code()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await StartAsync(time);
        using var browser = await SignedInAsync(portal);
        using var other = await SignedInAsync(portal);

        using var oldMarker = await GetAsync(browser, Authorize("&prompt=login&ship_signed_in_again=1"));
        using var otherCase = await GetAsync(browser, Authorize("&prompt=login&SHIP_REAUTH=forged"));
        using var forged = await GetAsync(browser, Authorize("&prompt=login&ship_reauth=forged"));
        using var forgedMaxAge = await GetAsync(browser, Authorize("&max_age=0&ship_reauth=forged"));
        using var first = await GetAsync(browser, Authorize("&prompt=login"));
        var returnUrl = SignInAgainTo(first);
        using var withoutSigningIn = await GetAsync(browser, returnUrl);
        await SignInToAsync(browser, returnUrl);
        using var otherSession = await GetAsync(other, returnUrl);
        using var otherRequest = await GetAsync(browser, returnUrl.Replace("nonce=nonce-1", "nonce=nonce-2", StringComparison.Ordinal));
        using var own = await GetAsync(browser, returnUrl);

        SignInAgainTo(oldMarker);
        Assert.DoesNotContain("SHIP_REAUTH", SignInAgainTo(otherCase), StringComparison.Ordinal);
        Assert.Equal(
            ["login_required", "login_required", "login_required", "login_required", "login_required"],
            new[] { forged, forgedMaxAge, withoutSigningIn, otherSession, otherRequest }.Select(response => Query(response)["error"]));
        Assert.True(Query(own).ContainsKey("code"));
    }

    [Fact]
    public async Task A_silent_request_with_max_age_zero_is_login_required_even_in_the_sign_ins_second()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await StartAsync(time);
        var (code, browser) = await CodeAsync(portal);
        using var app = portal.Factory.CreateClient();
        using var tokens = await TokenAsync(app, code, _verifier);
        var hint = JsonNode.Parse(await tokens.Content.ReadAsStringAsync(Ct))!["id_token"]!.GetValue<string>();

        using var response = await GetAsync(browser, Authorize($"&prompt=none&max_age=0&id_token_hint={hint}"));

        Assert.Equal("login_required", Query(response)["error"]);
        browser.Dispose();
    }

    [Fact]
    public async Task A_max_age_that_ran_out_is_met_by_signing_in_again_and_a_missing_second_factor_ends_the_trip()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await StartAsync(time);
        using var browser = await SignedInAsync(portal);
        time.Advance(TimeSpan.FromMinutes(10));

        using var stale = await GetAsync(browser, Authorize("&max_age=60"));
        var returnUrl = await SignInToAsync(browser, SignInAgainTo(stale));
        time.Advance(TimeSpan.FromSeconds(45));
        using var back = await GetAsync(browser, returnUrl);
        using var mfa = await GetAsync(browser, Authorize("&prompt=login&acr_values=mfa"));
        using var stillNoMfa = await GetAsync(browser, await SignInToAsync(browser, SignInAgainTo(mfa)));

        Assert.True(Query(back).ContainsKey("code"));
        Assert.Equal("access_denied", Query(stillNoMfa)["error"]);
    }

    [Fact]
    public async Task The_second_sign_in_step_keeps_the_proof_however_long_it_takes()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var files = new FakeAuthenticatorFiles();
        var key = new FixedAuthenticatorKey(6);
        await using var portal = await StartAsync(
            time,
            brokerServices: services =>
            {
                services.AddSingleton<IAuthenticatorStore>(files);
                services.AddSingleton<IAuthenticatorKey>(key);
            },
            extraPolicy: new Dictionary<string, string?> { ["Authenticator:Enabled"] = "true", ["Authenticator:SignIn"] = "Optional" });
        using var browser = await SignedInAsync(portal);
        var secret = Authenticators.NewSecret();
        var sid = FakeDirectory.Jordan.Sid;
        files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, time.GetUtcNow(), [], OtpFormat.Ship), sid, key.Value.Span);

        using var first = await GetAsync(browser, Authorize("&max_age=0&acr_values=mfa"));
        var returnUrl = SignInAgainTo(first);
        using var password = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, returnUrl);
        var page = await browser.GetStringAsync(password.Headers.Location, Ct);
        time.Advance(TimeSpan.FromMinutes(2));
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(page),
            ["code"] = Totp.Compute(secret, Totp.StepAt(time.GetUtcNow())),
        });
        using var verified = await browser.PostAsync(new Uri("/auth/signin/code", UriKind.Relative), content, Ct);
        var finished = time.GetUtcNow().ToUnixTimeSeconds();
        time.Advance(TimeSpan.FromSeconds(5));
        using var back = await GetAsync(browser, verified.Headers.Location!.OriginalString);
        using var app = portal.Factory.CreateClient();
        using var token = await TokenAsync(app, Query(back)["code"], _verifier);

        // The app checks now - auth_time against max_age, so auth_time is when the code finished the sign-in.
        var idToken = JsonNode.Parse(await token.Content.ReadAsStringAsync(Ct))!["id_token"]!.GetValue<string>();
        Assert.Equal(finished, JsonNode.Parse(Base64Url.DecodeFromChars(idToken.Split('.')[1]))!["auth_time"]!.GetValue<long>());
    }

    [Fact]
    public async Task A_sign_in_proof_from_before_the_portal_restarted_proves_nothing()
    {
        await using var portal = await StartAsync();
        // The same keys and clock with nothing remembered, as after a restart.
        var before = ActivatorUtilities.CreateInstance<OidcReauthentication>(portal.Factory.Services);
        var after = ActivatorUtilities.CreateInstance<OidcReauthentication>(portal.Factory.Services);
        var demand = before.Ask("request");
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.SignedInFor, OidcReauthentication.DemandIn($"{OidcEndpoints.AuthorizePath}?{OidcReauthentication.Parameter}={demand}")!)]));

        Assert.NotNull(before.Check(user, demand, "request"));
        Assert.Null(after.Check(user, demand, "request"));
    }

    [Theory]
    [InlineData("consent")]
    [InlineData("select_account")]
    public async Task A_prompt_to_ask_the_person_shows_a_page_whose_continue_finishes_the_request(string prompt)
    {
        await using var portal = await StartAsync();
        using var browser = await SignedInAsync(portal);

        using var response = await GetAsync(browser, Authorize($"&prompt={prompt}").Replace("openid%20email", "openid%20profile%20email", StringComparison.Ordinal));
        var page = response.Headers.Location!.OriginalString;
        using var shown = await GetAsync(browser, page);
        var html = WebUtility.HtmlDecode(await shown.Content.ReadAsStringAsync(Ct));

        Assert.StartsWith(OidcContinue.PagePath + "?", page, StringComparison.Ordinal);
        Assert.Contains("Use a different account", html, StringComparison.Ordinal);
        Assert.Equal(prompt == "consent", html.Contains("will be told", StringComparison.Ordinal));
        if (prompt == "consent")
        {
            // Everything the profile scope sends is named (OidcClaims).
            Assert.All(["sign-in name", "photo", "admin or helpdesk", "password expires", "recovery", "authenticator app"], said => Assert.Contains(said, html, StringComparison.Ordinal));
        }

        using (var request = new HttpRequestMessage(HttpMethod.Get, new Uri(page, UriKind.RelativeOrAbsolute)))
        {
            request.Headers.Add("Sec-Fetch-Dest", "iframe");
            using var framed = await browser.SendAsync(request, Ct);
            Assert.DoesNotContain(">Continue</a>", await framed.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }

        Assert.Contains("error=access_denied", html, StringComparison.Ordinal);

        using var finished = await GetAsync(browser, Link(html, "ship-auth-button"));
        Assert.True(Query(finished).ContainsKey("code"));
    }

    [Fact]
    public async Task The_continue_parameter_only_counts_for_the_session_and_request_the_page_showed_it_to()
    {
        await using var portal = await StartAsync();
        using var browser = await SignedInAsync(portal);
        using var other = await SignedInAsync(portal);

        using var response = await GetAsync(browser, Authorize("&prompt=consent"));
        using var shown = await GetAsync(browser, response.Headers.Location!.OriginalString);
        var link = Link(WebUtility.HtmlDecode(await shown.Content.ReadAsStringAsync(Ct)), "ship-auth-button");
        using var elsewhere = await GetAsync(other, link);
        using var changed = await GetAsync(browser, link.Replace("state=state-1", "state=state-2", StringComparison.Ordinal));
        using var madeUp = await GetAsync(browser, Authorize($"&prompt=consent&{OidcContinue.Parameter}=yes"));

        Assert.All([elsewhere, changed, madeUp], answer =>
            Assert.StartsWith(OidcContinue.PagePath + "?", answer.Headers.Location!.OriginalString, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Another_account_is_a_new_sign_in_for_the_same_request()
    {
        await using var portal = await StartAsync();
        using var browser = await SignedInAsync(portal);

        using var response = await GetAsync(browser, Authorize("&prompt=select_account"));
        using var shown = await GetAsync(browser, response.Headers.Location!.OriginalString);
        var html = WebUtility.HtmlDecode(await shown.Content.ReadAsStringAsync(Ct));
        var link = Regex.Match(html, "href=\"(/signin\\?[^\"]*)\"").Groups[1].Value;

        Assert.Contains($"{OidcReauthentication.Parameter}%3D", link, StringComparison.Ordinal);
        Assert.DoesNotContain(OidcContinue.Parameter, link, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Signing_in_again_and_being_asked_work_together()
    {
        await using var portal = await StartAsync();
        using var browser = await SignedInAsync(portal);

        using var demanded = await GetAsync(browser, Authorize("&prompt=login%20consent"));
        using var back = await GetAsync(browser, await SignInToAsync(browser, SignInAgainTo(demanded)));
        using var shown = await GetAsync(browser, back.Headers.Location!.OriginalString);
        using var finished = await GetAsync(browser, Link(WebUtility.HtmlDecode(await shown.Content.ReadAsStringAsync(Ct)), "ship-auth-button"));

        Assert.True(Query(finished).ContainsKey("code"));
    }

    private static string Link(string html, string cssClass) =>
        Regex.Match(html, $"<a class=\"{cssClass}\" href=\"([^\"]*)\"").Groups[1].Value;

    [Fact]
    public async Task Sign_in_is_off_unless_the_broker_and_public_url_agree_on_the_issuer()
    {
        await using var portal = await StartAsync(brokerIssuer: "https://other.example.test");
        using var browser = await SignedInAsync(portal);
        using var app = portal.Factory.CreateClient();

        using var authorize = await GetAsync(browser, Authorize());
        using var token = await TokenAsync(app, "not-a-code", _verifier);

        Assert.Equal((HttpStatusCode.NotFound, HttpStatusCode.NotFound), (authorize.StatusCode, token.StatusCode));
        Assert.Null(authorize.Headers.Location);
    }

    // An app's form post from its own site: the SameSite=Lax session cookie stays behind.
    private static async Task<HttpResponseMessage> CrossSitePostAsync(PortalWithBroker portal, string url)
    {
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var form = new StringContent(url[(url.IndexOf('?', StringComparison.Ordinal) + 1)..], new MediaTypeHeaderValue("application/x-www-form-urlencoded"));
        return await client.PostAsync(new Uri(OidcEndpoints.AuthorizePath, UriKind.Relative), form, Ct);
    }

    [Theory]
    [InlineData("&prompt=none")]
    [InlineData("")]
    public async Task A_cross_site_post_goes_on_as_ships_own_get_which_brings_the_session(string prompt)
    {
        await using var portal = await StartAsync();
        var (code, browser) = await CodeAsync(portal);
        using var app = portal.Factory.CreateClient();
        using var tokens = await TokenAsync(app, code, _verifier);
        var hint = JsonNode.Parse(await tokens.Content.ReadAsStringAsync(Ct))!["id_token"]!.GetValue<string>();
        var request = Authorize($"{prompt}&id_token_hint={hint}");
        using var stranger = portal.CreateBrowser();

        using var posted = await CrossSitePostAsync(portal, request);
        var onward = BackToApp(posted);
        using var signedIn = await GetAsync(browser, onward);
        using var nobody = await GetAsync(stranger, onward);

        Assert.Equal(request, onward);
        Assert.True(Query(signedIn).ContainsKey("code"));
        if (prompt.Length > 0)
        {
            Assert.Equal("login_required", Query(nobody)["error"]);
        }
        else
        {
            Assert.StartsWith("/signin?returnUrl=%2Foidc%2Fauthorize%3F", nobody.Headers.Location!.OriginalString, StringComparison.Ordinal);
        }

        browser.Dispose();
    }

    [Fact]
    public async Task A_cross_site_post_keeps_every_parameter_and_is_refused_before_going_on()
    {
        await using var portal = await StartAsync();
        using var browser = await SignedInAsync(portal);

        using var extras = await CrossSitePostAsync(portal, Authorize("&ui_locales=en&ui_locales=fr&prompt=login"));
        var onward = BackToApp(extras);
        using var again = await GetAsync(browser, onward);
        using var repeated = await CrossSitePostAsync(portal, Authorize("&nonce=twice"));
        using var unsupported = await CrossSitePostAsync(portal, Authorize("&request_uri=https%3A%2F%2Fevil.example%2Fr"));
        using var elsewhere = await CrossSitePostAsync(portal, Authorize(redirectUri: "https://evil.example/cb"));

        Assert.Equal(["en", "fr"], QueryHelpers.ParseQuery(onward[onward.IndexOf('?', StringComparison.Ordinal)..])["ui_locales"].ToArray());
        Assert.StartsWith(OidcEndpoints.AuthorizePath + "?", SignInAgainTo(again), StringComparison.Ordinal);
        Assert.StartsWith(Callback + "?", BackToApp(repeated), StringComparison.Ordinal);
        Assert.Equal("invalid_request", Query(repeated)["error"]);
        Assert.Equal("request_uri_not_supported", Query(unsupported)["error"]);
        Assert.Equal(HttpStatusCode.BadRequest, elsewhere.StatusCode);
        Assert.DoesNotContain("evil.example", await elsewhere.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_post_too_long_to_go_on_as_a_get_is_sent_back_to_the_app()
    {
        await using var portal = await StartAsync();
        var fits = Authorize("&padding=");
        fits += new string('x', OidcSignInEndpoints.MaxOnwardUrlLength - fits.Length);

        using var longest = await CrossSitePostAsync(portal, fits);
        using var tooLong = await CrossSitePostAsync(portal, fits + "x");

        Assert.Equal(fits, BackToApp(longest));
        Assert.StartsWith(Callback + "?", BackToApp(tooLong), StringComparison.Ordinal);
        Assert.Equal(("invalid_request", "state-1"), (Query(tooLong)["error"], Query(tooLong)["state"]));
    }

    // A form sent without Content-Length, as chunked HTTP/1.1 and streamed HTTP/2 bodies are.
    internal sealed class UnsizedForm : HttpContent
    {
        private readonly byte[] _body;

        public UnsizedForm(IEnumerable<KeyValuePair<string, string>> fields)
        {
            _body = Encoding.ASCII.GetBytes(string.Join('&', fields.Select(field => $"{Uri.EscapeDataString(field.Key)}={Uri.EscapeDataString(field.Value)}")));
            Headers.ContentType = new MediaTypeHeaderValue("application/x-www-form-urlencoded");
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => stream.WriteAsync(_body).AsTask();

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private static readonly string[] OnlyCallback = [Callback];
    private static readonly string[] Everyone = ["everyone"];
    private static readonly string[] FamilyOnly = ["Family"];

    private static readonly Dictionary<string, string?> FeedOn = new()
    {
        ["OidcClients:Clients:0:GroupClaimFilter:0"] = "Family",
        ["OidcClients:Clients:0:DirectoryFeed"] = "true",
    };

    private static async Task<HttpResponseMessage> FeedTokenAsync(HttpClient app, string? scope = "ship.directory.read", string secret = Secret, Dictionary<string, string>? extra = null)
    {
        var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials" };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        foreach (var (key, value) in extra ?? [])
        {
            form[key] = value;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative)) { Content = new FormUrlEncodedContent(form) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"homeport:{secret}")));
        return await app.SendAsync(request, Ct);
    }

    [Fact]
    public async Task The_directory_feed_scope_is_refused_until_an_admin_turns_it_on()
    {
        await using var portal = await StartAsync();
        using var app = portal.Factory.CreateClient();

        using var off = await FeedTokenAsync(app);

        Assert.Equal(HttpStatusCode.BadRequest, off.StatusCode);
        Assert.Contains("unauthorized_client", await off.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_the_feed_on_the_client_credentials_grant_gives_a_feed_only_token_and_nothing_else()
    {
        await using var portal = await StartAsync(extraPolicy: FeedOn);
        using var app = portal.Factory.CreateClient();

        using var granted = await FeedTokenAsync(app);
        using var wrongSecret = await FeedTokenAsync(app, secret: Secret + "x");
        using var noScope = await FeedTokenAsync(app, scope: null);
        using var otherScope = await FeedTokenAsync(app, scope: "ship.directory.read openid");
        using var mixed = await FeedTokenAsync(app, extra: new() { ["code"] = "x" });

        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);
        var body = System.Text.Json.Nodes.JsonNode.Parse(await granted.Content.ReadAsStringAsync(Ct))!.AsObject();
        Assert.Equal("Bearer", body["token_type"]!.GetValue<string>());
        Assert.Equal("ship.directory.read", body["scope"]!.GetValue<string>());
        Assert.Equal(300, body["expires_in"]!.GetValue<long>());
        Assert.False(body.ContainsKey("id_token"));
        Assert.False(body.ContainsKey("refresh_token"));
        Assert.Equal("no-store", granted.Headers.CacheControl?.ToString());
        Assert.Equal(HttpStatusCode.Unauthorized, wrongSecret.StatusCode);
        Assert.Contains("invalid_scope", await noScope.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Contains("invalid_scope", await otherScope.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Contains("invalid_request", await mixed.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);

        // The token is for the feed only: userinfo and the picture don't know it.
        using var userInfo = new HttpRequestMessage(HttpMethod.Get, new Uri(OidcEndpoints.UserInfoPath, UriKind.Relative));
        userInfo.Headers.Authorization = new AuthenticationHeaderValue("Bearer", body["access_token"]!.GetValue<string>());
        using var refused = await app.SendAsync(userInfo, Ct);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
    }

    private static readonly Guid FeedAnn = new("00000000-0000-0000-0000-000000000001");
    private static readonly Guid FeedBob = new("00000000-0000-0000-0000-000000000002");
    private static readonly Guid FeedFamily = new("00000000-0000-0000-0000-000000000010");
    private static readonly Guid FeedKids = new("00000000-0000-0000-0000-000000000011");

    private sealed class FeedSource(string family = "Family") : Ship.Broker.Core.DirectoryFeed.IDirectoryFeedSource
    {
        public Task<IReadOnlyList<Ship.Broker.Core.DirectoryFeed.FeedSourceUser>> ReadUsersAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Ship.Broker.Core.DirectoryFeed.FeedSourceUser>>(
                [new(FeedAnn, "ann", "Ann Example", "ann@example.test", true, false, "S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1001"), new(FeedBob, "bob", "Bob Example", null, false, true, "S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1002")]);

        public Task<IReadOnlyList<Ship.Broker.Core.DirectoryFeed.FeedSourceGroup>> ReadGroupsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Ship.Broker.Core.DirectoryFeed.FeedSourceGroup>>(
                [new(FeedFamily, family, $"CN={family},DC=example,DC=test", [FeedAnn, FeedKids], "S-1-5-21-1-2-3-1101"), new(FeedKids, "Kids", "CN=Kids,DC=example,DC=test", [FeedBob], "S-1-5-21-1-2-3-1102"),
                    new(new("00000000-0000-0000-0000-000000000012"), "Domain Users", "CN=Domain Users,DC=example,DC=test", [], "S-1-5-21-1-2-3-513")]);
    }

    private static async Task<(HttpResponseMessage Response, System.Text.Json.Nodes.JsonObject? Body)> FeedGetAsync(HttpClient app, string token, string path)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var response = await app.SendAsync(request, Ct);
        var text = await response.Content.ReadAsStringAsync(Ct);
        return (response, text.StartsWith('{') ? System.Text.Json.Nodes.JsonNode.Parse(text)!.AsObject() : null);
    }

    private static Action<IServiceCollection> WithFeedSource => services => services.AddSingleton<Ship.Broker.Core.DirectoryFeed.IDirectoryFeedSource>(new FeedSource());

    [Fact]
    public void A_non_person_in_the_directory_feed_says_its_kind()
    {
        var json = Ship.Portal.Oidc.DirectoryFeedEndpoints.Item(new Ship.Channel.DirectoryFeedItem(
            Ship.Channel.DirectoryFeedTypes.User, FeedAnn, Username: "svc-backup", Enabled: true, Locked: false, Kind: Ship.Channel.DirectoryFeedKinds.Service));

        Assert.Equal("service", json["kind"]!.GetValue<string>());
    }

    [Fact]
    public async Task The_directory_feed_gives_what_the_app_sees_in_the_contracts_shapes_and_only_to_its_own_token()
    {
        await using var portal = await StartAsync(extraPolicy: FeedOn, brokerServices: WithFeedSource);
        using var app = portal.Factory.CreateClient();
        using var granted = await FeedTokenAsync(app);
        var token = System.Text.Json.Nodes.JsonNode.Parse(await granted.Content.ReadAsStringAsync(Ct))!["access_token"]!.GetValue<string>();

        var (snapshot, body) = await FeedGetAsync(app, token, "/api/directory/v1/snapshot?limit=100");
        var (changes, none) = await FeedGetAsync(app, token, "/api/directory/v1/changes?cursor=" + Uri.EscapeDataString(body!["cursor"]!.GetValue<string>()));
        var (resync, resyncBody) = await FeedGetAsync(app, token, "/api/directory/v1/changes?cursor=c1.nope.1");
        var (noCursor, _) = await FeedGetAsync(app, token, "/api/directory/v1/changes");
        var (extra, _) = await FeedGetAsync(app, token, "/api/directory/v1/snapshot?filter=x");
        var (zero, _) = await FeedGetAsync(app, token, "/api/directory/v1/snapshot?limit=0");
        var (twice, _) = await FeedGetAsync(app, token, "/api/directory/v1/snapshot?limit=1&limit=2");
        var (forged, _) = await FeedGetAsync(app, "not-a-token", "/api/directory/v1/snapshot");

        Assert.Equal(HttpStatusCode.OK, snapshot.StatusCode);
        Assert.Equal("no-store", snapshot.Headers.CacheControl?.ToString());
        Assert.False(snapshot.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.Null(body["next"]);
        var items = body["items"]!.AsArray().Select(item => item!.AsObject()).ToDictionary(item => item["id"]!.GetValue<string>());
        var ann = items[FeedAnn.ToString("D")];
        Assert.Equal("user", ann["type"]!.GetValue<string>());
        Assert.Equal("ann", ann["username"]!.GetValue<string>());
        Assert.Equal("Ann Example", ann["displayName"]!.GetValue<string>());
        Assert.True(ann["enabled"]!.GetValue<bool>());
        Assert.False(ann["locked"]!.GetValue<bool>());
        Assert.Matches("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$", ann["changedAt"]!.GetValue<string>());
        // C24 1.1: a person has no kind on the wire.
        Assert.False(ann.ContainsKey("kind"));
        var bob = items[FeedBob.ToString("D")];
        Assert.Null(bob["email"]);
        Assert.False(bob["enabled"]!.GetValue<bool>());
        Assert.True(bob["locked"]!.GetValue<bool>());
        var family = items[FeedFamily.ToString("D")];
        Assert.Equal("Family", family["name"]!.GetValue<string>());
        Assert.Equal([FeedAnn.ToString("D")], family["members"]!.AsArray().Select(id => id!.GetValue<string>()));
        Assert.Equal([FeedKids.ToString("D")], family["memberGroups"]!.AsArray().Select(id => id!.GetValue<string>()));
        Assert.False(family.ContainsKey("hidden"));
        // Kids isn't in the app's group filter: structure only, with no name.
        var kids = items[FeedKids.ToString("D")];
        Assert.Null(kids["name"]);
        Assert.True(kids["hidden"]!.GetValue<bool>());
        Assert.Equal(HttpStatusCode.OK, changes.StatusCode);
        Assert.Empty(none!["items"]!.AsArray());
        Assert.False(none["more"]!.GetValue<bool>());
        Assert.Equal(HttpStatusCode.Gone, resync.StatusCode);
        Assert.Equal("resync_required", resyncBody!["error"]!.GetValue<string>());
        Assert.Equal("cursor_expired", resyncBody["reason"]!.GetValue<string>());
        Assert.NotNull(body["totals"]!["people"]);
        Assert.NotNull(body["totals"]!["groups"]);
        Assert.Equal(HttpStatusCode.BadRequest, noCursor.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, extra.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, zero.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, twice.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);
    }

    [Fact]
    public async Task A_renamed_group_and_a_changed_filter_are_told_apart_and_neither_sends_data()
    {
        await using var portal = await StartAsync(
            extraPolicy: FeedOn,
            brokerServices: services => services.AddSingleton<Ship.Broker.Core.DirectoryFeed.IDirectoryFeedSource>(new FeedSource("Relations")));
        using var app = portal.Factory.CreateClient();
        using var granted = await FeedTokenAsync(app);
        var token = System.Text.Json.Nodes.JsonNode.Parse(await granted.Content.ReadAsStringAsync(Ct))!["access_token"]!.GetValue<string>();

        var (unresolved, body) = await FeedGetAsync(app, token, "/api/directory/v1/snapshot");
        var (changed, reason) = await FeedGetAsync(app, token, "/api/directory/v1/changes?cursor=c1.0000000000000000-0000000000000000.1");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, unresolved.StatusCode);
        Assert.Equal("""{"error":"group_unresolved"}""", body!.ToJsonString());
        Assert.Equal(TimeSpan.FromSeconds(60), unresolved.Headers.RetryAfter?.Delta);
        // The unresolved group still comes first: there's no answer to start again with yet.
        Assert.Equal(HttpStatusCode.ServiceUnavailable, changed.StatusCode);
        Assert.Equal("group_unresolved", reason!["error"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_cursor_from_other_settings_is_410_filter_changed()
    {
        await using var portal = await StartAsync(extraPolicy: FeedOn, brokerServices: WithFeedSource);
        using var app = portal.Factory.CreateClient();
        using var granted = await FeedTokenAsync(app);
        var token = System.Text.Json.Nodes.JsonNode.Parse(await granted.Content.ReadAsStringAsync(Ct))!["access_token"]!.GetValue<string>();

        var (response, body) = await FeedGetAsync(app, token, "/api/directory/v1/changes?cursor=c1.0000000000000000-0000000000000000.1");

        Assert.Equal(HttpStatusCode.Gone, response.StatusCode);
        Assert.Equal("filter_changed", body!["reason"]!.GetValue<string>());

        // A cursor from before the upgrade, when the feed still listed app accounts, Administrator and Guest.
        var (old, upgraded) = await FeedGetAsync(app, token, "/api/directory/v1/changes?cursor=c1.0123456789abcdef.5");
        Assert.Equal(HttpStatusCode.Gone, old.StatusCode);
        Assert.Equal("filter_changed", upgraded!["reason"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_token_for_userinfo_does_not_open_the_directory_feed()
    {
        await using var portal = await StartAsync(extraPolicy: FeedOn, brokerServices: WithFeedSource);
        var (code, _) = await CodeAsync(portal);
        using var app = portal.Factory.CreateClient();
        using var exchange = await TokenAsync(app, code, _verifier);
        var access = System.Text.Json.Nodes.JsonNode.Parse(await exchange.Content.ReadAsStringAsync(Ct))!["access_token"]!.GetValue<string>();

        var (response, _) = await FeedGetAsync(app, access, "/api/directory/v1/snapshot");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Too_many_wrong_secrets_from_one_address_are_limited()
    {
        await using var portal = await StartAsync(extraPolicy: FeedOn);
        using var app = portal.Factory.CreateClient();

        HttpResponseMessage? last = null;
        for (var i = 0; i <= Ship.Portal.Oidc.OidcFeedTokenLimiter.PerClient; i++)
        {
            last?.Dispose();
            last = await FeedTokenAsync(app, secret: Secret + "x");
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, last!.StatusCode);
        Assert.Equal("60", last.Headers.RetryAfter?.Delta?.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
        last.Dispose();
    }

    [Fact]
    public async Task A_flood_of_wrong_secrets_never_stops_the_right_one()
    {
        await using var portal = await StartAsync(extraPolicy: FeedOn);
        using var app = portal.Factory.CreateClient();
        using var first = await FeedTokenAsync(app);

        // The test server's callers all share one address, as callers behind a proxy would.
        for (var i = 0; i < Ship.Portal.Oidc.OidcFeedTokenLimiter.PerSource; i++)
        {
            (await FeedTokenAsync(app, secret: Secret + "x")).Dispose();
        }

        using var wrong = await FeedTokenAsync(app, secret: Secret + "x");
        using var right = await FeedTokenAsync(app);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, wrong.StatusCode);
        Assert.Equal(HttpStatusCode.OK, right.StatusCode);
    }

    [Fact]
    public async Task An_app_whose_feed_is_turned_off_is_limited_even_though_its_secret_worked_before()
    {
        static string Policy(bool feed) => System.Text.Json.JsonSerializer.Serialize(new
        {
            OidcClients = new
            {
                Issuer,
                Clients = new[]
                {
                    new
                    {
                        ClientId = "homeport", Name = "HomePort", RedirectUris = OnlyCallback, AllowedGroups = Everyone,
                        ClientSecretHash = OidcClientSecrets.Hash(Secret), GroupClaimFilter = FamilyOnly, DirectoryFeed = feed,
                    },
                },
            },
        });
        var file = new InMemoryPolicyFile(Policy(feed: true));
        await using var portal = await PortalWithBroker.StartAsync(
            policyFile: file, brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()),
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer)));
        using var app = portal.Factory.CreateClient();
        using var granted = await FeedTokenAsync(app);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);

        file.Edit(Policy(feed: false));
        var answers = new List<HttpStatusCode>();
        for (var i = 0; i <= Ship.Portal.Oidc.OidcFeedTokenLimiter.PerSource; i++)
        {
            using var answer = await FeedTokenAsync(app);
            answers.Add(answer.StatusCode);
        }

        Assert.Equal(HttpStatusCode.BadRequest, answers[0]);
        Assert.Equal(HttpStatusCode.TooManyRequests, answers[^1]);
    }

    [Fact]
    public void Failed_tries_count_by_address_and_in_all_and_never_against_the_app()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var limiter = new Ship.Portal.Oidc.OidcFeedTokenLimiter(time);
        static IPAddress Address(int n) => new([10, 0, (byte)(n / 250), (byte)(n % 250 + 1)]);
        var app = IPAddress.Parse("192.0.2.10");

        // Twenty addresses guessing: each is stopped at its own limit, and together at the total.
        var taken = 0;
        for (var i = 0; i < 20 * (Ship.Portal.Oidc.OidcFeedTokenLimiter.PerSource + 5); i++)
        {
            taken += limiter.TryTake(Address(i % 20), "homeport", "guess" + i) is null ? 0 : 1;
        }

        Assert.Equal(Ship.Portal.Oidc.OidcFeedTokenLimiter.InAll, taken);
        for (var i = 0; i < Ship.Portal.Oidc.OidcFeedTokenLimiter.PerClient; i++)
        {
            var attempt = limiter.TryTake(app, "homeport", "secret");
            Assert.NotNull(attempt);
            limiter.Succeeded(attempt);
        }

        // The app's own budget is used by its successes only.
        Assert.Null(limiter.TryTake(app, "homeport", "secret"));
        time.Advance(TimeSpan.FromMinutes(1));
        Assert.NotNull(limiter.TryTake(app, "homeport", "secret"));
    }

    [Fact]
    public async Task Forms_without_a_length_are_read_up_to_32_KiB()
    {
        await using var portal = await StartAsync();
        using var browser = await SignedInAsync(portal);
        using var app = portal.Factory.CreateClient();
        var request = QueryHelpers.ParseQuery(Authorize()[OidcEndpoints.AuthorizePath.Length..])
            .ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

        using var authorizeForm = new UnsizedForm(request);
        using var posted = await browser.PostAsync(new Uri(OidcEndpoints.AuthorizePath, UriKind.Relative), authorizeForm, Ct);
        using var authorize = await GetAsync(browser, BackToApp(posted));
        var fields = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = Query(authorize)["code"], ["redirect_uri"] = Callback,
            ["code_verifier"] = _verifier, ["client_id"] = "homeport", ["client_secret"] = Secret,
        };
        using var tooLargeForm = new UnsizedForm(fields.Append(new("padding", new string('x', 32 * 1024))));
        using var tooLarge = await app.PostAsync(new Uri(OidcEndpoints.TokenPath, UriKind.Relative), tooLargeForm, Ct);
        using var tokenForm = new UnsizedForm(fields);
        using var token = await app.PostAsync(new Uri(OidcEndpoints.TokenPath, UriKind.Relative), tokenForm, Ct);
        request["padding"] = new string('x', 32 * 1024);
        using var tooLargeAuthorizeForm = new UnsizedForm(request);
        using var tooLargeAuthorize = await browser.PostAsync(new Uri(OidcEndpoints.AuthorizePath, UriKind.Relative), tooLargeAuthorizeForm, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, tooLarge.StatusCode);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, tooLargeAuthorize.StatusCode);
    }
}
