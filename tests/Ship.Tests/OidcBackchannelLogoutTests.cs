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
    private const string HomePortOrigin = "https://home.example.test";
    private const string OtherHost = "https://other.example.test";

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
        // No client ID: the home portal, signing out in its own frame.
        Assert.Equal(Backchannel, (await Sign(broker, new(null, null, JordanGuid.ToString("D"), HomePortOrigin))).PayloadAs<OidcLogoutTokenResult>()!.Address);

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

    private static async Task<PortalWithBroker> PortalAsync(FakeApp app, bool docked = false, bool onlyHomePort = false)
    {
        var policy = Policy();
        if (docked)
        {
            policy["Dock:Hosts:0:Origin"] = HomePortOrigin;
            policy["Dock:Hosts:0:Name"] = "HomePort";
            policy["Dock:Hosts:0:AccountPages"] = "true";
            if (!onlyHomePort)
            {
                policy["Dock:Hosts:1:Origin"] = OtherHost;
                policy["Dock:Hosts:1:Name"] = "Another portal";
            }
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

    private static async Task<HttpResponseMessage> SignOutAsync(HttpClient browser, Action<HttpRequestMessage>? more = null, Dictionary<string, string>? fields = null)
    {
        var page = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), Ct);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"|name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        Assert.True(token.Success, "no antiforgery token on /me");
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/auth/signout", UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>(fields ?? [])
            {
                ["__RequestVerificationToken"] = token.Groups[1].Success ? token.Groups[1].Value : token.Groups[2].Value,
            }),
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

    // Signing out in a frame: the frame header, and the host the page's CSP named, as the page puts it in the form.
    private static Task<HttpResponseMessage> SignOutFramedAsync(PortalWithBroker portal, HttpClient browser, string host) =>
        SignOutAsync(browser, request => request.Headers.Add("Sec-Fetch-Dest", "iframe"), new Dictionary<string, string>
        {
            [Ship.Portal.Auth.SignOutFrameHost.Field] = Ship.Portal.Auth.SignOutFrameHost.Protect(
                portal.Factory.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), host),
        });

    private static async Task<PortalWithBroker> DockedAsync(FakeApp app, bool onlyHomePort = false)
    {
        var portal = await PortalAsync(app, docked: true, onlyHomePort);
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.FrameAncestors>().EnsureFreshAsync(Ct);
        return portal;
    }

    [Fact]
    public async Task Signing_out_in_the_home_portals_frame_of_a_session_that_never_signed_in_to_it_signs_the_person_out_of_it()
    {
        var app = new FakeApp();
        await using var portal = await DockedAsync(app);
        // The frame's own SHIP session never signed in to HomePort (a browser may keep a frame's cookies apart).
        using var framed = await SignedInAsync(portal);

        (await SignOutFramedAsync(portal, framed, HomePortOrigin)).Dispose();
        await app.Got.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);

        // The person, not a session: HomePort ends all of their sessions from SHIP.
        var (address, token) = Assert.Single(app.Received);
        Assert.Equal(Backchannel, address.ToString());
        var claims = Part(token, 1);
        Assert.Equal(JordanGuid.ToString("D"), claims["sub"]!.GetValue<string>());
        Assert.False(claims.ContainsKey("sid"));
    }

    [Fact]
    public async Task Signing_out_in_the_home_portals_frame_of_the_session_it_signed_in_with_ends_only_that_session()
    {
        var app = new FakeApp();
        await using var portal = await DockedAsync(app);
        using var framed = await SignedInAsync(portal);
        var idToken = await SignInToHomePortAsync(portal, framed);

        (await SignOutFramedAsync(portal, framed, HomePortOrigin)).Dispose();
        await app.Got.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await Task.Delay(300, Ct);

        // Only its sid: the person's sessions elsewhere stay.
        var (_, token) = Assert.Single(app.Received);
        Assert.Equal(Part(idToken, 1)["sid"]!.GetValue<string>(), Part(token, 1)["sid"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_framed_pages_sign_out_carries_the_host_its_CSP_named()
    {
        var app = new FakeApp();
        // The one host that may show it, so its CSP names just that one.
        await using var portal = await DockedAsync(app, onlyHomePort: true);
        using var browser = await SignedInAsync(portal);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/me", UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Dest", "iframe");

        using var response = await browser.SendAsync(request, Ct);
        var page = await response.Content.ReadAsStringAsync(Ct);

        var field = Regex.Match(page, $"name=\"{Ship.Portal.Auth.SignOutFrameHost.Field}\" value=\"([^\"]+)\"");
        Assert.True(field.Success, "no frame host in the framed page's sign-out");
        Assert.Equal(HomePortOrigin, Ship.Portal.Auth.SignOutFrameHost.Read(
            portal.Factory.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), WebUtility.HtmlDecode(field.Groups[1].Value)));
    }

    [Fact]
    public async Task Signing_out_in_another_hosts_frame_never_signs_the_person_out_of_the_home_portal()
    {
        var app = new FakeApp();
        await using var portal = await DockedAsync(app);
        using var framed = await SignedInAsync(portal);
        using var noHost = await SignedInAsync(portal);

        (await SignOutFramedAsync(portal, framed, OtherHost)).Dispose();
        // A frame whose page named no single host.
        (await SignOutAsync(noHost, request => request.Headers.Add("Sec-Fetch-Dest", "iframe"))).Dispose();

        await Task.Delay(500, Ct);
        Assert.Empty(app.Received);
    }

    [Fact]
    public async Task The_broker_signs_a_home_portal_sign_out_only_for_its_own_frame()
    {
        var broker = Broker();
        var sub = JordanGuid.ToString("D");
        Task<BrokerResponse> Sign(OidcLogoutTokenRequest request) => broker.SendAsync(_time, OidcOperations.SignLogoutToken, request);

        Assert.True((await Sign(new(null, null, sub, HomePortOrigin))).Success);
        Assert.True((await Sign(new(null, null, sub, HomePortOrigin + "/portal/whatever"))).Success);
        Assert.Equal(OidcErrorCodes.NoBackchannel, (await Sign(new(null, null, sub, OtherHost))).ErrorCode);
        Assert.Equal(OidcErrorCodes.NoBackchannel, (await Sign(new(null, null, sub, "http://home.example.test"))).ErrorCode);
        Assert.Equal(OidcErrorCodes.NoBackchannel, (await Sign(new(null, null, sub, HomePortOrigin, ["homeport"]))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await Sign(new(null, null, sub))).ErrorCode);
    }

    [Fact]
    public async Task An_account_wide_sign_out_reaches_apps_whose_SHIP_session_is_already_gone()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        await SignInToHomePortAsync(portal, browser);
        (await SignOutAsync(browser)).Dispose();
        await app.Got.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await Task.Delay(300, Ct);
        app.Received.Clear();

        // "Wasn't me", with no SHIP session left that signed in to HomePort.
        portal.Factory.Services.GetRequiredService<Ship.Portal.Auth.SessionRevocations>().SecureAccount(FakeDirectory.Jordan.Sid, "jordan.langley");

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (app.Received.IsEmpty && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50, Ct);
        }

        var (_, token) = Assert.Single(app.Received);
        var claims = Part(token, 1);
        Assert.Equal(JordanGuid.ToString("D"), claims["sub"]!.GetValue<string>());
        Assert.False(claims.ContainsKey("sid"));
    }

    [Fact]
    public async Task A_code_whose_session_ended_before_the_app_redeemed_it_is_refused()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var page = await browser.GetStringAsync(new Uri(AuthorizeRequest(verifier), UriKind.Relative), Ct);
        var code = QueryHelpers.ParseQuery(new Uri(Refresh(page)).Query)["code"].ToString();

        (await SignOutAsync(browser)).Dispose();
        using var client = portal.Factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = Callback, ["code_verifier"] = verifier,
            }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"homeport:{Secret}")));
        using var response = await client.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_grant", JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!["error"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_session_that_ends_while_its_app_sign_in_is_under_way_gives_the_app_nothing()
    {
        var app = new FakeApp();
        PortalWithBroker? started = null;
        await using var portal = started = await PortalWithBroker.StartAsync(policy: Policy(),
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer))
            {
                TestServices = services => services.AddHttpClient(OidcBackchannelLogout.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => app),
            },
            brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()),
            wrapBroker: inner => new EndsSessionsWhileSigning(inner, () => started!));
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid });
        using var browser = await SignedInAsync(portal);

        using var response = await browser.GetAsync(new Uri(AuthorizeRequest(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))), UriKind.Relative), Ct);
        var page = await response.Content.ReadAsStringAsync(Ct);

        var back = new Uri(Refresh(page));
        Assert.Equal("login_required", QueryHelpers.ParseQuery(back.Query)["error"].ToString());
        Assert.False(QueryHelpers.ParseQuery(back.Query).ContainsKey("code"));
    }

    // Ends every session of the account just as the broker signs its ID token: another tab signing out, an admin, "Wasn't me".
    private sealed class EndsSessionsWhileSigning(IBrokerRequestHandler inner, Func<PortalWithBroker> portal) : IBrokerRequestHandler
    {
        public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            var response = await inner.HandleAsync(request, cancellationToken);
            if (request.Operation == OidcOperations.SignIdToken)
            {
                portal().Factory.Services.GetRequiredService<Ship.Portal.Auth.SessionActivity>().EndAll(FakeDirectory.Jordan.Sid, null, null);
            }

            return response;
        }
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

/// <summary>The pieces of back-channel sign-out that need no portal.</summary>
public class OidcBackchannelLogoutPartsTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("ship-oidc-apps-").FullName;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 31, 12, 0, 0, TimeSpan.Zero));

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private string File => Path.Combine(_folder, OidcAccountApps.FileName);

    [Fact]
    public void HomePorts_address_comes_from_the_callbacks_path_on_its_own_host()
    {
        static OidcClient Client(string callback) => new() { ClientId = "homeport", HomePortal = true, RedirectUris = [callback] };

        Assert.Equal("https://home.example.test", OidcHomePort.BaseOf(Client("https://home.example.test" + OidcHomePort.CallbackPath)));
        Assert.Equal("https://home.example.test:8443/portal", OidcHomePort.BaseOf(Client("https://home.example.test:8443/portal" + OidcHomePort.CallbackPath)));
        // The host "api" with the path /v2/oidc/ship/callback: not a HomePort callback, and never a sign-out page on another host.
        Assert.Null(OidcHomePort.BaseOf(Client("https://api/v2/oidc/ship/callback")));
        Assert.False(OidcHomePort.AllowsPostLogout(Client("https://api/v2/oidc/ship/callback"), "https://signed-out"));
        Assert.Null(OidcHomePort.BaseOf(Client("https://home.example.test" + OidcHomePort.CallbackPath + "?x=1")));
        Assert.Null(OidcHomePort.BaseOf(Client("https://user@home.example.test" + OidcHomePort.CallbackPath)));
    }

    [Fact]
    public void The_account_list_is_never_written_bigger_than_it_is_read_back()
    {
        var apps = new OidcAccountApps(File, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcAccountApps>.Instance, maxFileBytes: 4096);
        for (var i = 0; i < 200; i++)
        {
            _time.Advance(TimeSpan.FromSeconds(1));
            apps.Remember($"S-1-5-21-1-2-3-{1000 + i}", $"user{i}", Guid.NewGuid().ToString("D"), new string('a', 60));
        }

        Assert.True(new FileInfo(File).Length <= 4096);
        var reloaded = new OidcAccountApps(File, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcAccountApps>.Instance, maxFileBytes: 4096);
        // The newest survive.
        Assert.NotNull(reloaded.Find("S-1-5-21-1-2-3-1199", null));
    }

    [Fact]
    public void An_account_is_kept_until_each_app_has_answered()
    {
        var apps = new OidcAccountApps(File, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcAccountApps>.Instance);
        const string sid = "S-1-5-21-1-2-3-1100";
        var sub = Guid.NewGuid().ToString("D");
        apps.Remember(sid, "jordan.langley", sub, "homeport");
        apps.Remember(sid, "jordan.langley", sub, "grafana");

        Assert.Equal(["homeport", "grafana"], apps.Find(sid, null)!.Clients);
        apps.Forget(sid, sub, "homeport");
        Assert.Equal(["grafana"], apps.Find(sid, null)!.Clients);
        // Found by username when an older broker sent no SID.
        Assert.NotNull(apps.Find(null, "jordan.langley"));
        apps.Forget(sid, sub, "grafana");
        Assert.Null(apps.Find(sid, null));
    }

    [Fact]
    public void Clearing_the_signed_out_mark_also_undoes_one_set_earlier_in_the_same_request()
    {
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();

        OidcSignedOutMark.Set(context);
        OidcSignedOutMark.Clear(context);

        Assert.False(OidcSignedOutMark.IsSet(context));
        var cookie = Assert.Single(context.Response.Headers.SetCookie, value => value!.StartsWith(OidcSignedOutMark.Cookie + "=", StringComparison.Ordinal));
        Assert.Contains("expires=Thu, 01 Jan 1970", cookie, StringComparison.OrdinalIgnoreCase);
    }
}
