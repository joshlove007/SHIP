using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Oidc;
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
    private static readonly Guid JoshGuid = Guid.Parse("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11");

    private readonly string _verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static string ChallengeFor(string verifier) => Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private static async Task<PortalWithBroker> StartAsync()
    {
        var portal = await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?>
            {
                ["OidcClients:Issuer"] = Issuer,
                ["OidcClients:Clients:0:ClientId"] = "homeport",
                ["OidcClients:Clients:0:Name"] = "HomePort",
                ["OidcClients:Clients:0:RedirectUris:0"] = Callback,
                ["OidcClients:Clients:0:AllowedGroups:0"] = "everyone",
                ["OidcClients:Clients:0:ClientSecretHash"] = OidcClientSecrets.Hash(Secret),
            },
            brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()),
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer)));
        portal.Directory.Replace(FakeDirectory.Josh with { ObjectGuid = JoshGuid });
        return portal;
    }

    private static async Task<HttpClient> SignedInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", FakeDirectory.Password)).Dispose();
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
        Assert.Equal((Issuer, JoshGuid.ToString("D"), "homeport", "nonce-1"),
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
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", FakeDirectory.Password, authorize);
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
}
