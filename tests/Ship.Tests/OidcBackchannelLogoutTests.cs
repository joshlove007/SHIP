using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Oidc;
using Ship.Channel;
using Ship.Portal.Oidc;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>Back-channel sign-out for apps (and a docked HomePort): the logout token, who gets one, and sign-out from an app.</summary>
public class OidcBackchannelLogoutTests
{
    private const string Issuer = "https://ship.example.test";
    private const string HomePort = "https://home.example.test/portal";
    private const string Callback = HomePort + OidcHomePort.CallbackPath;
    private const string Backchannel = HomePort + OidcHomePort.BackchannelPath;
    private const string SignedOut = HomePort + OidcHomePort.SignedOutPath;
    private const string Secret = "backchannel-test-secret-only-not-for-production";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;
    private static readonly Guid JordanGuid = Guid.Parse("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11");

    private readonly FakeTimeProvider _time = TestBroker.Clock();

    private static Dictionary<string, string?> Policy(bool homePortal = true, string? backchannel = null)
    {
        var policy = new Dictionary<string, string?>
        {
            ["OidcClients:Issuer"] = Issuer,
            ["OidcClients:Clients:0:ClientId"] = "homeport",
            ["OidcClients:Clients:0:Name"] = "HomePort",
            ["OidcClients:Clients:0:RedirectUris:0"] = Callback,
            ["OidcClients:Clients:0:AllowedGroups:0"] = "everyone",
            ["OidcClients:Clients:0:HomePortal"] = homePortal ? "true" : "false",
            ["OidcClients:Clients:0:ClientSecretHash"] = OidcClientSecrets.Hash(Secret),
            ["OidcClients:Clients:1:ClientId"] = "grafana",
            ["OidcClients:Clients:1:Name"] = "Grafana",
            ["OidcClients:Clients:1:RedirectUris:0"] = "https://grafana.example.test/login/generic_oauth",
            ["OidcClients:Clients:1:AllowedGroups:0"] = "everyone",
            ["OidcClients:Clients:1:ClientSecretHash"] = OidcClientSecrets.Hash(Secret),
        };
        if (backchannel is not null)
        {
            policy["OidcClients:Clients:0:BackchannelLogoutUri"] = backchannel;
        }

        return policy;
    }

    private IBrokerRequestHandler Broker(Dictionary<string, string?>? policy = null)
    {
        var directory = new FakeDirectory();
        directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid });
        return TestBroker.Create(directory, _time, policy: policy ?? Policy(), services: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()));
    }

    private static JsonObject Part(string token, int index) => JsonNode.Parse(Base64Url.DecodeFromChars(token.Split('.')[index]))!.AsObject();

    [Fact]
    public async Task A_logout_token_has_only_the_back_channel_claims_and_is_signed_with_the_providers_key()
    {
        var broker = Broker();
        var sid = OidcSessionIds.ForSessionRecord("a-session-record");

        var response = await broker.SendAsync(_time, OidcOperations.SignLogoutToken, new OidcLogoutTokenRequest("homeport", sid, JordanGuid.ToString("D")));

        Assert.True(response.Success, response.ErrorMessage);
        var result = response.PayloadAs<OidcLogoutTokenResult>()!;
        Assert.Equal(Backchannel, result.Address);
        var keys = (await broker.SendAsync(_time, OidcOperations.GetKeys, null)).PayloadAs<OidcKeySet>()!;
        var key = Assert.Single(keys.Keys);
        Assert.Equal($$"""{"alg":"RS256","typ":"JWT","kid":"{{key.Kid}}"}""", Encoding.UTF8.GetString(Base64Url.DecodeFromChars(result.LogoutToken.Split('.')[0])));
        var claims = Part(result.LogoutToken, 1);
        Assert.Equal(["iss", "aud", "iat", "exp", "jti", "events", "sid", "sub"], claims.Select(pair => pair.Key));
        Assert.Equal(Issuer, claims["iss"]!.GetValue<string>());
        Assert.Equal("homeport", claims["aud"]!.GetValue<string>());
        Assert.Equal(_time.GetUtcNow().ToUnixTimeSeconds(), claims["iat"]!.GetValue<long>());
        Assert.Equal(120, claims["exp"]!.GetValue<long>() - claims["iat"]!.GetValue<long>());
        Assert.Equal(32, claims["jti"]!.GetValue<string>().Length);
        Assert.Empty(claims["events"]![OidcLogoutTokenOperation.BackchannelEvent]!.AsObject());
        Assert.Equal(sid, claims["sid"]!.GetValue<string>());
        Assert.Equal(JordanGuid.ToString("D"), claims["sub"]!.GetValue<string>());
        var parts = result.LogoutToken.Split('.');
        using var rsa = RSA.Create(new RSAParameters { Modulus = Base64Url.DecodeFromChars(key.N), Exponent = Base64Url.DecodeFromChars(key.E) });
        Assert.True(rsa.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Base64Url.DecodeFromChars(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Every token is new.
        var again = (await broker.SendAsync(_time, OidcOperations.SignLogoutToken, new OidcLogoutTokenRequest("homeport", sid))).PayloadAs<OidcLogoutTokenResult>()!;
        Assert.NotEqual(claims["jti"]!.GetValue<string>(), Part(again.LogoutToken, 1)["jti"]!.GetValue<string>());
        Assert.False(Part(again.LogoutToken, 1).ContainsKey("sub"));
    }

    [Fact]
    public async Task Only_apps_with_a_back_channel_address_get_one_and_an_address_an_admin_entered_wins()
    {
        var sid = OidcSessionIds.ForSessionRecord("a-session-record");
        Task<BrokerResponse> Sign(IBrokerRequestHandler broker, OidcLogoutTokenRequest request) => broker.SendAsync(_time, OidcOperations.SignLogoutToken, request);

        var broker = Broker();
        Assert.Equal(OidcErrorCodes.NoBackchannel, (await Sign(broker, new("grafana", sid))).ErrorCode);
        Assert.Equal(OidcErrorCodes.UnknownClient, (await Sign(broker, new("nobody", sid))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await Sign(broker, new("homeport", null))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await Sign(broker, new("homeport", "not a sid"))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await Sign(broker, new("homeport", null, "not-a-guid"))).ErrorCode);
        // No client ID: the home portal.
        Assert.Equal(Backchannel, (await Sign(broker, new(null, null, JordanGuid.ToString("D")))).PayloadAs<OidcLogoutTokenResult>()!.Address);

        // Not ticked Home portal: SHIP can't tell it's a HomePort.
        Assert.Equal(OidcErrorCodes.NoBackchannel, (await Sign(Broker(Policy(homePortal: false)), new("homeport", sid))).ErrorCode);
        var entered = (await Sign(Broker(Policy(backchannel: "https://elsewhere.example.test/logout")), new("homeport", sid))).PayloadAs<OidcLogoutTokenResult>()!;
        Assert.Equal("https://elsewhere.example.test/logout", entered.Address);
    }

    [Fact]
    public void HomePorts_sign_out_return_page_is_allowed_without_registering_it()
    {
        var client = new OidcClient { ClientId = "homeport", HomePortal = true, RedirectUris = [Callback] };

        Assert.True(OidcHomePort.AllowsPostLogout(client, SignedOut));
        Assert.False(OidcHomePort.AllowsPostLogout(client, HomePort + "/elsewhere"));
        Assert.False(OidcHomePort.AllowsPostLogout(new OidcClient { ClientId = "homeport", RedirectUris = [Callback] }, SignedOut));
        // Two HomePorts on one app: no guessing.
        Assert.Null(OidcHomePort.BaseOf(new OidcClient { ClientId = "homeport", HomePortal = true, RedirectUris = [Callback, "https://other.example.test" + OidcHomePort.CallbackPath] }));
        Assert.Null(OidcHomePort.BaseOf(new OidcClient { ClientId = "homeport", HomePortal = true, RedirectUris = ["http://localhost:8080" + OidcHomePort.CallbackPath] }));
    }

    [Fact]
    public void The_portal_and_the_broker_work_out_the_same_sid()
    {
        const string portalSessionId = "the-portal-session-id";

        Assert.Equal(OidcSessionIds.ForSessionRecord(Ship.Portal.Auth.SessionActivity.IdOf(portalSessionId)), OidcSessionIds.ForPortalSession(portalSessionId));
        Assert.True(OidcSessionIds.IsValid(OidcSessionIds.ForPortalSession(portalSessionId)));
        Assert.NotEqual(OidcSessionIds.ForPortalSession(portalSessionId), OidcSessionIds.ForPortalSession("another"));
    }

    /// <summary>The app's back-channel address, as SHIP's portal sees it from its server.</summary>
    private sealed class FakeApp(bool answers = true) : HttpMessageHandler
    {
        public ConcurrentQueue<(Uri Address, string Token)> Received { get; } = new();

        public TaskCompletionSource Got { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken));
            Received.Enqueue((request.RequestUri!, form["logout_token"].ToString()));
            Got.TrySetResult();
            if (!answers)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private static async Task<PortalWithBroker> PortalAsync(FakeApp app, bool docked = false)
    {
        var policy = Policy();
        if (docked)
        {
            policy["Dock:Hosts:0:Origin"] = "https://home.example.test";
            policy["Dock:Hosts:0:Name"] = "HomePort";
        }

        var portal = await PortalWithBroker.StartAsync(policy: policy,
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer))
            {
                TestServices = services => services.AddHttpClient(OidcBackchannelLogout.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => app),
            },
            brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()));
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid });
        return portal;
    }

    private static async Task<HttpClient> SignedInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static string Refresh(string page)
    {
        var refresh = Regex.Match(page, "<meta http-equiv=\"refresh\" content=\"0;url=([^\"]+)\" />");
        Assert.True(refresh.Success, page);
        return WebUtility.HtmlDecode(refresh.Groups[1].Value);
    }

    private static string AuthorizeRequest(string verifier) => QueryHelpers.AddQueryString(OidcEndpoints.AuthorizePath, new Dictionary<string, string?>
    {
        ["response_type"] = "code", ["client_id"] = "homeport", ["redirect_uri"] = Callback, ["scope"] = "openid", ["state"] = "state", ["nonce"] = "nonce",
        ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ["code_challenge_method"] = "S256",
    });

    // "Sign in with SHIP" for HomePort, all the way: the ID token HomePort gets.
    private static async Task<string> SignInToHomePortAsync(PortalWithBroker portal, HttpClient browser)
    {
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var page = await browser.GetStringAsync(new Uri(AuthorizeRequest(verifier), UriKind.Relative), Ct);
        using var app = portal.Factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code", ["code"] = QueryHelpers.ParseQuery(new Uri(Refresh(page)).Query)["code"].ToString(),
                ["redirect_uri"] = Callback, ["code_verifier"] = verifier,
            }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"homeport:{Secret}")));
        using var response = await app.SendAsync(request, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!["id_token"]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> SignOutAsync(HttpClient browser, Action<HttpRequestMessage>? more = null)
    {
        var page = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), Ct);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"|name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        Assert.True(token.Success, "no antiforgery token on /me");
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/auth/signout", UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = token.Groups[1].Success ? token.Groups[1].Value : token.Groups[2].Value }),
        };
        more?.Invoke(request);
        return await browser.SendAsync(request, Ct);
    }

    [Fact]
    public async Task Signing_out_of_SHIP_tells_the_apps_that_session_signed_in_to_with_its_sid()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        var idToken = await SignInToHomePortAsync(portal, browser);
        // Another session of the same person that never signed in to HomePort.
        using var other = await SignedInAsync(portal);

        (await SignOutAsync(other)).Dispose();
        await Task.Delay(300, Ct);
        Assert.Empty(app.Received);

        (await SignOutAsync(browser)).Dispose();
        await app.Got.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);

        var (address, token) = Assert.Single(app.Received);
        Assert.Equal(Backchannel, address.ToString());
        var claims = Part(token, 1);
        Assert.Equal(Part(idToken, 1)["sid"]!.GetValue<string>(), claims["sid"]!.GetValue<string>());
        Assert.Equal("homeport", claims["aud"]!.GetValue<string>());
        Assert.False(claims.ContainsKey("nonce"));
    }

    [Fact]
    public async Task An_app_that_never_answers_doesnt_hold_up_the_sign_out()
    {
        var app = new FakeApp(answers: false);
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        await SignInToHomePortAsync(portal, browser);

        var watch = Stopwatch.StartNew();
        using var signedOut = await SignOutAsync(browser);
        watch.Stop();

        Assert.Equal(HttpStatusCode.Redirect, signedOut.StatusCode);
        Assert.True(watch.Elapsed < OidcBackchannelLogout.TryTimeout, $"sign-out took {watch.Elapsed}");
        await app.Got.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
    }

    [Fact]
    public async Task Signing_out_inside_the_home_portals_frame_signs_the_person_out_of_it()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app, docked: true);
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.FrameAncestors>().EnsureFreshAsync(Ct);
        // The frame's own SHIP session never signed in to HomePort (a browser may keep a frame's cookies apart).
        using var framed = await SignedInAsync(portal);

        (await SignOutAsync(framed, request => request.Headers.Add("Sec-Fetch-Dest", "iframe"))).Dispose();
        await app.Got.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);

        // The person, not a session: HomePort ends all of their sessions from SHIP.
        var (address, token) = Assert.Single(app.Received);
        Assert.Equal(Backchannel, address.ToString());
        var claims = Part(token, 1);
        Assert.Equal(JordanGuid.ToString("D"), claims["sub"]!.GetValue<string>());
        Assert.False(claims.ContainsKey("sid"));
    }

    [Fact]
    public async Task Signing_out_at_SHIPs_own_address_doesnt_sign_the_person_out_of_the_home_portal()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app, docked: true);
        using var browser = await SignedInAsync(portal);

        (await SignOutAsync(browser)).Dispose();

        await Task.Delay(300, Ct);
        Assert.Empty(app.Received);
    }

    [Fact]
    public async Task An_apps_sign_out_without_a_hint_asks_and_only_its_own_yes_signs_out()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        var request = OidcEndpoints.EndSessionPath + "?client_id=homeport&post_logout_redirect_uri=" + Uri.EscapeDataString(SignedOut) + "&state=done";

        var page = await browser.GetStringAsync(new Uri(request, UriKind.Relative), Ct);

        Assert.Contains("Sign out of SHIP?", page, StringComparison.Ordinal);
        Assert.Contains(OidcUserInfoEndpoints.ConfirmLogoutPath, page, StringComparison.Ordinal);
        var fields = Regex.Matches(page, "<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\" />")
            .ToDictionary(match => WebUtility.HtmlDecode(match.Groups[1].Value), match => WebUtility.HtmlDecode(match.Groups[2].Value));
        Assert.Equal(SignedOut, fields["post_logout_redirect_uri"]);
        Assert.True((await browser.GetAsync(new Uri("/me", UriKind.Relative), Ct)).IsSuccessStatusCode);

        // Another site's post, without the page's token.
        var forged = new Dictionary<string, string>(fields);
        forged.Remove(fields.Keys.Single(key => key.StartsWith("__", StringComparison.Ordinal)));
        using var refused = await browser.PostAsync(new Uri(OidcUserInfoEndpoints.ConfirmLogoutPath, UriKind.Relative), new FormUrlEncodedContent(forged), Ct);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        // A sign-out address the app didn't register.
        var elsewhere = new Dictionary<string, string>(fields) { ["post_logout_redirect_uri"] = "https://attacker.example.test/" };
        using var notRegistered = await browser.PostAsync(new Uri(OidcUserInfoEndpoints.ConfirmLogoutPath, UriKind.Relative), new FormUrlEncodedContent(elsewhere), Ct);
        Assert.Equal(HttpStatusCode.BadRequest, notRegistered.StatusCode);
        Assert.True((await browser.GetAsync(new Uri("/me", UriKind.Relative), Ct)).IsSuccessStatusCode);

        using var yes = await browser.PostAsync(new Uri(OidcUserInfoEndpoints.ConfirmLogoutPath, UriKind.Relative), new FormUrlEncodedContent(fields), Ct);

        Assert.Equal(HttpStatusCode.Redirect, yes.StatusCode);
        Assert.Equal(SignedOut + "?state=done", yes.Headers.Location?.OriginalString);
        Assert.False((await browser.GetAsync(new Uri("/me", UriKind.Relative), Ct)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task With_someone_else_signed_in_than_the_hint_names_it_asks_by_name_and_either_answer_goes_back()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var first = await SignedInAsync(portal);
        var hint = await SignInToHomePortAsync(portal, first);
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Guid.Parse("0b7c4a52-3d1e-4c55-8f4a-2a9d7e1c6b30") });
        using var other = await SignedInAsync(portal);
        var request = QueryHelpers.AddQueryString(OidcEndpoints.EndSessionPath, new Dictionary<string, string?>
        {
            ["id_token_hint"] = hint, ["post_logout_redirect_uri"] = SignedOut, ["state"] = "done",
        });

        var page = await other.GetStringAsync(new Uri(request, UriKind.Relative), Ct);

        Assert.Contains("Sign out of SHIP?", page, StringComparison.Ordinal);
        Assert.Contains("someone else is signed in", page, StringComparison.Ordinal);
        Assert.Contains(FakeDirectory.Jordan.DisplayName, page, StringComparison.Ordinal);
        Assert.Contains($"href=\"{WebUtility.HtmlEncode(SignedOut + "?state=done")}\">No, go back", page, StringComparison.Ordinal);
        Assert.True((await other.GetAsync(new Uri("/me", UriKind.Relative), Ct)).IsSuccessStatusCode);
        var fields = Regex.Matches(page, "<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\" />")
            .ToDictionary(match => WebUtility.HtmlDecode(match.Groups[1].Value), match => WebUtility.HtmlDecode(match.Groups[2].Value));

        using var yes = await other.PostAsync(new Uri(OidcUserInfoEndpoints.ConfirmLogoutPath, UriKind.Relative), new FormUrlEncodedContent(fields), Ct);

        Assert.Equal(SignedOut + "?state=done", yes.Headers.Location?.OriginalString);
        Assert.False((await other.GetAsync(new Uri("/me", UriKind.Relative), Ct)).IsSuccessStatusCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task With_nobody_signed_in_it_goes_straight_back_to_the_checked_address(bool withState)
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = portal.CreateBrowser();
        using var discovery = await browser.GetAsync(new Uri("/.well-known/openid-configuration", UriKind.Relative), Ct);
        Assert.True(JsonNode.Parse(await discovery.Content.ReadAsStringAsync(Ct))!["backchannel_logout_supported"]!.GetValue<bool>());

        using var response = await browser.GetAsync(new Uri(OidcEndpoints.EndSessionPath + "?client_id=homeport&post_logout_redirect_uri=" +
            Uri.EscapeDataString(SignedOut) + (withState ? "&state=done" : string.Empty), UriKind.Relative), Ct);
        using var unregistered = await browser.GetAsync(new Uri(OidcEndpoints.EndSessionPath + "?client_id=homeport&post_logout_redirect_uri=" +
            Uri.EscapeDataString("https://attacker.example.test/"), UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(withState ? SignedOut + "?state=done" : SignedOut, response.Headers.Location?.OriginalString);
        Assert.Equal(HttpStatusCode.BadRequest, unregistered.StatusCode);
    }

    [Fact]
    public async Task After_an_apps_sign_out_the_next_sign_in_from_this_browser_asks_first()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        // HomePort signed out and sent the browser to SHIP's sign-out page; the person stays signed in to SHIP.
        (await browser.GetAsync(new Uri(OidcEndpoints.EndSessionPath + "?client_id=homeport", UriKind.Relative), Ct)).Dispose();

        using var authorize = await browser.GetAsync(new Uri(AuthorizeRequest("a-verifier-that-is-long-enough-for-pkce-0123456789"), UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, authorize.StatusCode);
        Assert.StartsWith(OidcContinue.PagePath, authorize.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }
}
