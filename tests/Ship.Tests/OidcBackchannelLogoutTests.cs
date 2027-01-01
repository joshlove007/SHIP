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
using Ship.Portal.Auth;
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
        // Always a named app: nothing signs "all of the person's sessions" for whichever app is the home portal.
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await Sign(broker, new(null!, null, JordanGuid.ToString("D")))).ErrorCode);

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

    /// <summary>An app that answers each try as told (null: never, until the try's time is up), noting when each came, on the fake clock.</summary>
    private sealed class ScriptedApp(FakeTimeProvider time, Func<int, HttpStatusCode?> answer) : HttpMessageHandler, IHttpClientFactory
    {
        public ConcurrentQueue<(TimeSpan At, string Token)> Tries { get; } = new();

        /// <summary>How many tries it has left unanswered.</summary>
        public int Unanswered => _unanswered;

        private int _unanswered;

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken));
            var index = Tries.Count;
            Tries.Enqueue((time.GetUtcNow() - Start, form["logout_token"].ToString()));
            if (answer(index) is null)
            {
                Interlocked.Increment(ref _unanswered);
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return new HttpResponseMessage(answer(index)!.Value) { RequestMessage = request };
        }
    }

    private static readonly DateTimeOffset Start = new(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);

    /// <summary>The fake clock, noting how long each timer made on it was set for (the waits, and each try's time limit).</summary>
    private sealed class WatchedClock(FakeTimeProvider inner) : TimeProvider
    {
        public ConcurrentQueue<TimeSpan> Timers { get; } = new();

        public override DateTimeOffset GetUtcNow() => inner.GetUtcNow();

        public override long GetTimestamp() => inner.GetTimestamp();

        public override long TimestampFrequency => inner.TimestampFrequency;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Timers.Enqueue(dueTime);
            return inner.CreateTimer(callback, state, dueTime, period);
        }
    }

    // Sends one sign-out with the portal's broker. The fake clock moves on only when the sender is waiting for it: by a retry's
    // wait when it's waiting that out, or by a try's time limit when the app left that try unanswered. So the times are exact.
    private static async Task<bool> SendOnFakeClockAsync(PortalWithBroker portal, FakeTimeProvider time, ScriptedApp app)
    {
        var clock = new WatchedClock(time);
        var services = portal.Factory.Services;
        var sender = new OidcBackchannelLogout(
            new SessionActivity(time), services.GetRequiredService<OidcAccountApps>(), services.GetRequiredService<Ship.Portal.Auth.SessionChains>(),
            services.GetRequiredService<Ship.Portal.Broker.BrokerClient>(),
            app, clock, Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcBackchannelLogout>.Instance);
        var sending = sender.SendAsync(new OidcBackchannelLogout.Job("homeport", OidcSessionIds.ForSessionRecord("a-session-record"), "jordan.langley"), Ct);

        async Task<bool> Until(Func<bool> done)
        {
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (!done() && !sending.IsCompleted && DateTime.UtcNow < deadline)
            {
                await Task.Delay(5, Ct);
            }

            return done();
        }

        var handled = 0;
        var unanswered = 0;
        while (await Until(() => clock.Timers.Count > handled))
        {
            var due = clock.Timers.ElementAt(handled);
            if (due == OidcBackchannelLogout.TryTimeout)
            {
                // A try's time limit: it runs out only when the app doesn't answer; otherwise the next timer is the retry's wait.
                await Until(() => app.Unanswered > unanswered || clock.Timers.Count > handled + 1);
                if (app.Unanswered > unanswered)
                {
                    unanswered++;
                    time.Advance(due);
                }
            }
            else
            {
                Assert.Contains(due, OidcBackchannelLogout.RetryDelays);
                time.Advance(due);
            }

            handled++;
        }

        Assert.True(sending.IsCompleted, "still sending");
        return await sending;
    }

    // The tries came at these times, in seconds from the first.
    private static void AssertTriesAt(ScriptedApp app, params double[] seconds) =>
        Assert.Equal(seconds, app.Tries.Select(attempt => (attempt.At - app.Tries.First().At).TotalSeconds));

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task A_busy_or_failing_app_is_tried_four_times_after_2_10_and_30_seconds_with_a_fresh_token_each_time(HttpStatusCode status)
    {
        var time = new FakeTimeProvider(Start);
        var app = new ScriptedApp(time, _ => status);
        await using var portal = await PortalAsync(new FakeApp());

        Assert.False(await SendOnFakeClockAsync(portal, time, app));

        AssertTriesAt(app, 0, 2, 12, 42);
        var jtis = app.Tries.Select(attempt => Part(attempt.Token, 1)["jti"]!.GetValue<string>()).ToList();
        Assert.Equal(jtis.Count, jtis.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public async Task An_app_that_doesnt_answer_in_time_is_tried_again_and_one_that_then_answers_is_done()
    {
        var time = new FakeTimeProvider(Start);
        // No answer twice (five seconds each), then an answer.
        var app = new ScriptedApp(time, index => index < 2 ? null : HttpStatusCode.OK);
        await using var portal = await PortalAsync(new FakeApp());

        Assert.True(await SendOnFakeClockAsync(portal, time, app));

        AssertTriesAt(app, 0, 5 + 2, 5 + 2 + 5 + 10);
    }

    [Theory]
    [InlineData(HttpStatusCode.OK)]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.Found)]
    [InlineData(HttpStatusCode.TemporaryRedirect)]
    public async Task Any_other_answer_is_final_after_one_try(HttpStatusCode status)
    {
        var time = new FakeTimeProvider(Start);
        var app = new ScriptedApp(time, _ => status);
        await using var portal = await PortalAsync(new FakeApp());

        Assert.True(await SendOnFakeClockAsync(portal, time, app));

        Assert.Single(app.Tries);
    }

    private static async Task<PortalWithBroker> PortalAsync(FakeApp app, bool docked = false, Action<Dictionary<string, string?>>? change = null)
    {
        var policy = Policy();
        change?.Invoke(policy);
        if (docked)
        {
            policy["Dock:Hosts:0:Origin"] = HomePortOrigin;
            policy["Dock:Hosts:0:Name"] = "HomePort";
            policy["Dock:Hosts:0:AccountPages"] = "true";
            policy["Dock:Hosts:1:Origin"] = OtherHost;
            policy["Dock:Hosts:1:Name"] = "Another portal";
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
        // One session, never all of the person's.
        Assert.False(claims.ContainsKey("sub"));
    }

    [Fact]
    public async Task An_app_gets_no_code_while_the_list_of_apps_accounts_signed_in_to_cant_be_saved()
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        // A folder where the file goes: it can't be written.
        var path = portal.Factory.Services.GetRequiredService<OidcAccountApps>().Path!;
        File.Delete(path);
        Directory.CreateDirectory(path);

        var page = await browser.GetStringAsync(new Uri(AuthorizeRequest("a-verifier-that-is-long-enough-for-pkce-0000"), UriKind.Relative), Ct);

        var back = QueryHelpers.ParseQuery(new Uri(Refresh(page)).Query);
        Assert.Equal("temporarily_unavailable", back["error"].ToString());
        Assert.False(back.ContainsKey("code"));

        // Once it can be saved, the sign-in goes through.
        Directory.Delete(path);
        await SignInToHomePortAsync(portal, browser);
        Assert.Contains("homeport", System.IO.File.ReadAllText(path), StringComparison.Ordinal);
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

    // Signing out in a frame, as the browser says it.
    private static Task<HttpResponseMessage> SignOutFramedAsync(HttpClient browser) =>
        SignOutAsync(browser, request => request.Headers.Add("Sec-Fetch-Dest", "iframe"));

    private static async Task<PortalWithBroker> DockedAsync(FakeApp app)
    {
        var portal = await PortalAsync(app, docked: true);
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.FrameAncestors>().EnsureFreshAsync(Ct);
        return portal;
    }

    [Fact]
    public async Task Signing_out_in_the_home_portals_frame_of_a_session_that_never_signed_in_to_it_tells_it_nothing()
    {
        var app = new FakeApp();
        await using var portal = await DockedAsync(app);
        // The person is signed in to HomePort with another SHIP session (another device, or a frame whose cookies a browser
        // keeps apart): signing out here must not sign every device out of HomePort.
        using var other = await SignedInAsync(portal);
        await SignInToHomePortAsync(portal, other);
        using var framed = await SignedInAsync(portal);

        (await SignOutFramedAsync(framed)).Dispose();

        await Task.Delay(500, Ct);
        Assert.Empty(app.Received);
    }

    [Fact]
    public async Task Signing_out_in_the_home_portals_frame_of_the_session_it_signed_in_with_ends_only_that_session()
    {
        var app = new FakeApp();
        await using var portal = await DockedAsync(app);
        using var framed = await SignedInAsync(portal);
        var idToken = await SignInToHomePortAsync(portal, framed);

        (await SignOutFramedAsync(framed)).Dispose();
        await app.Got.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await Task.Delay(300, Ct);

        // Only its sid: the person's sessions elsewhere stay.
        var (_, token) = Assert.Single(app.Received);
        var claims = Part(token, 1);
        Assert.Equal(Part(idToken, 1)["sid"]!.GetValue<string>(), claims["sid"]!.GetValue<string>());
        Assert.False(claims.ContainsKey("sub"));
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

        // A page that goes on by itself, not a redirect, which the page's CSP form-action would block after the post.
        Assert.Equal(HttpStatusCode.OK, yes.StatusCode);
        Assert.Equal(SignedOut + "?state=done", Refresh(await yes.Content.ReadAsStringAsync(Ct)));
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

        Assert.Equal(HttpStatusCode.OK, yes.StatusCode);
        Assert.Equal(SignedOut + "?state=done", Refresh(await yes.Content.ReadAsStringAsync(Ct)));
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

    public enum AfterSignOut { SignedIn, Disabled, StatusUnreadable, BrokerDown }

    // With the signed-out mark set, a silent sign-in gets the answer it would get without it first (the suite sign-in profile's
    // §2.7 order: an outage, then a disabled account), and interaction_required only where it would have been signed in. Never
    // a code, and never the Continue page.
    [Theory]
    [InlineData(AfterSignOut.SignedIn, "interaction_required")]
    [InlineData(AfterSignOut.Disabled, "access_denied")]
    [InlineData(AfterSignOut.StatusUnreadable, "temporarily_unavailable")]
    // The broker can't even check the app and its address, so nothing goes back to it: SHIP's own "try again" page.
    [InlineData(AfterSignOut.BrokerDown, null)]
    public async Task After_a_sign_out_a_silent_sign_in_gets_the_brokers_answer_first(AfterSignOut state, string? expected)
    {
        var app = new FakeApp();
        await using var portal = await PortalAsync(app);
        using var browser = await SignedInAsync(portal);
        var hint = await SignInToHomePortAsync(portal, browser);
        var silent = new Uri(QueryHelpers.AddQueryString(AuthorizeRequest("a-verifier-that-is-long-enough-for-pkce-0123456789"),
            new Dictionary<string, string?> { ["prompt"] = "none", ["id_token_hint"] = hint }), UriKind.Relative);
        // A renewal before the sign-out goes through (and the portal has the keys that check the hint, so the broker being
        // down later is seen at the sign-in itself).
        Assert.Contains("code=", await browser.GetStringAsync(silent, Ct), StringComparison.Ordinal);
        (await browser.GetAsync(new Uri(OidcEndpoints.EndSessionPath + "?client_id=homeport", UriKind.Relative), Ct)).Dispose();
        switch (state)
        {
            case AfterSignOut.Disabled:
                portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false });
                break;
            case AfterSignOut.StatusUnreadable:
                portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false, StatusUnreadable = true });
                break;
            case AfterSignOut.BrokerDown:
                portal.DisconnectBroker();
                break;
        }

        using var authorize = await browser.GetAsync(silent, Ct);
        if (expected is null)
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, authorize.StatusCode);
            Assert.DoesNotContain("http-equiv=\"refresh\"", await authorize.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
            return;
        }

        var back = authorize.StatusCode == HttpStatusCode.Redirect
            ? authorize.Headers.Location!.OriginalString
            : Refresh(await authorize.Content.ReadAsStringAsync(Ct));
        Assert.StartsWith(Callback, back, StringComparison.Ordinal);
        var query = QueryHelpers.ParseQuery(new Uri(back).Query);
        Assert.Equal(expected, query["error"].ToString());
        Assert.False(query.ContainsKey("code"));
    }

    // Answers HomePort at once, and never answers Grafana (it's down).
    private sealed class OneAppDown(FakeTimeProvider time) : HttpMessageHandler, IHttpClientFactory
    {
        public ConcurrentQueue<TimeSpan> DownTries { get; } = new();

        public ConcurrentQueue<TimeSpan> Told { get; } = new();

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.Host is "grafana.example.test" || request.RequestUri.Host.EndsWith(".down.test", StringComparison.Ordinal))
            {
                DownTries.Enqueue(time.GetUtcNow() - Start);
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            Told.Enqueue(time.GetUtcNow() - Start);
            return new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request };
        }
    }

    [Fact]
    public async Task An_app_thats_down_gets_one_try_per_sid_after_the_first_and_holds_up_no_other_apps_logout()
    {
        var time = new FakeTimeProvider(Start);
        var apps = new OneAppDown(time);
        await using var portal = await PortalAsync(new FakeApp(),
            change: policy => policy["OidcClients:Clients:1:BackchannelLogoutUri"] = "https://grafana.example.test/logout/backchannel");
        var services = portal.Factory.Services;
        using var sender = new OidcBackchannelLogout(
            new SessionActivity(time), services.GetRequiredService<OidcAccountApps>(), services.GetRequiredService<SessionChains>(),
            services.GetRequiredService<Ship.Portal.Broker.BrokerClient>(), apps, time,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcBackchannelLogout>.Instance);
        await sender.StartAsync(Ct);

        // One chain: three sign-ins Grafana got, queued first, and 25 HomePort got (more than one turn's worth).
        sender.EnqueueChain(new SessionChains.Chain("key", FakeDirectory.Jordan.Sid, "jordan.langley",
            [new("record-1", ["grafana"]), new("record-2", ["grafana"]), new("record-3", ["grafana"]),
             .. Enumerable.Range(0, 25).Select(i => new SessionChains.Member("homeport-" + i, ["homeport"]))], time.GetUtcNow()));

        // HomePort is told of all of them without the clock moving at all: Grafana holds one sender, not every one.
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (apps.Told.Count < 25 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(5, Ct);
        }

        Assert.Equal(Enumerable.Repeat(TimeSpan.Zero, 25), apps.Told);

        // Grafana: the first sid gets every try (at 0, 7, 22 and 57 s), each after it only one, 5 s apart.
        for (var second = 0; second < 90 && DateTime.UtcNow < deadline; second++)
        {
            var seen = apps.DownTries.Count;
            time.Advance(TimeSpan.FromSeconds(1));
            var settle = DateTime.UtcNow.AddMilliseconds(50);
            while (apps.DownTries.Count == seen && DateTime.UtcNow < settle)
            {
                await Task.Delay(2, Ct);
            }
        }

        Assert.Equal(new double[] { 0, 7, 22, 57, 62, 67 }, apps.DownTries.Select(at => at.TotalSeconds));
        await sender.StopAsync(Ct);
    }

    [Fact]
    public async Task Four_apps_that_are_down_take_turns_so_another_apps_logout_goes_within_one_turn()
    {
        var time = new FakeTimeProvider(Start);
        var apps = new OneAppDown(time);
        string[] down = ["grafana", "down-2", "down-3", "down-4"];
        await using var portal = await PortalAsync(new FakeApp(), change: policy =>
        {
            policy["OidcClients:Clients:1:BackchannelLogoutUri"] = "https://grafana.example.test/logout/backchannel";
            for (var i = 2; i <= 4; i++)
            {
                policy[$"OidcClients:Clients:{i}:ClientId"] = "down-" + i;
                policy[$"OidcClients:Clients:{i}:Name"] = "Down " + i;
                policy[$"OidcClients:Clients:{i}:RedirectUris:0"] = $"https://app{i}.down.test/callback";
                policy[$"OidcClients:Clients:{i}:AllowedGroups:0"] = "everyone";
                policy[$"OidcClients:Clients:{i}:ClientSecretHash"] = OidcClientSecrets.Hash(Secret);
                policy[$"OidcClients:Clients:{i}:BackchannelLogoutUri"] = $"https://app{i}.down.test/logout/backchannel";
            }
        });
        var services = portal.Factory.Services;
        using var sender = new OidcBackchannelLogout(
            new SessionActivity(time), services.GetRequiredService<OidcAccountApps>(), services.GetRequiredService<SessionChains>(),
            services.GetRequiredService<Ship.Portal.Broker.BrokerClient>(), apps, time,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcBackchannelLogout>.Instance);
        await sender.StartAsync(Ct);

        // Four apps that never answer, with five people's sign-ins each (all 8 senders, and a line behind each), then HomePort's.
        for (var person = 0; person < 5; person++)
        {
            foreach (var client in down)
            {
                sender.EnqueueChain(new SessionChains.Chain($"key-{client}-{person}", "S-1-5-21-9-" + person, "person" + person,
                    [new SessionChains.Member($"record-{client}-{person}", [client])], time.GetUtcNow()));
            }
        }

        sender.EnqueueChain(new SessionChains.Chain("key-hp", FakeDirectory.Jordan.Sid, "jordan.langley", [new SessionChains.Member("record-hp", ["homeport"])], time.GetUtcNow()));

        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (apps.DownTries.Count < 8 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(5, Ct);
        }

        Assert.Equal(8, apps.DownTries.Count);
        Assert.Empty(apps.Told);

        // A turn for an app that never answers is every try of one sid: 62 s. HomePort goes when the first of them ends.
        for (var second = 0; second < 200 && apps.Told.IsEmpty && DateTime.UtcNow < deadline; second++)
        {
            var seen = apps.DownTries.Count;
            time.Advance(TimeSpan.FromSeconds(1));
            var settle = DateTime.UtcNow.AddMilliseconds(50);
            while (apps.DownTries.Count == seen && apps.Told.IsEmpty && DateTime.UtcNow < settle)
            {
                await Task.Delay(2, Ct);
            }
        }

        var told = Assert.Single(apps.Told);
        Assert.InRange(told.TotalSeconds, 60, 64);
        await sender.StopAsync(Ct);
    }

    [Fact]
    public async Task Jobs_for_an_app_using_its_two_senders_wait_in_its_line_counted_and_holding_none()
    {
        var time = new FakeTimeProvider(Start);
        var apps = new OneAppDown(time);
        await using var portal = await PortalAsync(new FakeApp(),
            change: policy => policy["OidcClients:Clients:1:BackchannelLogoutUri"] = "https://grafana.example.test/logout/backchannel");
        var services = portal.Factory.Services;
        using var sender = new OidcBackchannelLogout(
            new SessionActivity(time), services.GetRequiredService<OidcAccountApps>(), services.GetRequiredService<SessionChains>(),
            services.GetRequiredService<Ship.Portal.Broker.BrokerClient>(), apps, time,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcBackchannelLogout>.Instance);
        await sender.StartAsync(Ct);

        // Ten people's sign-ins Grafana got (ten jobs), then one HomePort got.
        for (var i = 0; i < 10; i++)
        {
            sender.EnqueueChain(new SessionChains.Chain("key-" + i, "S-1-5-21-9-" + i, "person" + i, [new SessionChains.Member("record-" + i, ["grafana"])], time.GetUtcNow()));
        }

        sender.EnqueueChain(new SessionChains.Chain("key-hp", FakeDirectory.Jordan.Sid, "jordan.langley", [new SessionChains.Member("record-hp", ["homeport"])], time.GetUtcNow()));

        var deadline = DateTime.UtcNow.AddSeconds(20);
        while ((apps.Told.IsEmpty || apps.DownTries.Count < 2 || sender.Pending != 8) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(5, Ct);
        }

        // Two of Grafana's being sent, eight in its line and counted, and HomePort told anyway: the line holds no sender.
        Assert.Equal(2, apps.DownTries.Count);
        Assert.Equal(8, sender.Pending);
        Assert.Single(apps.Told);
        await Task.Delay(100, Ct);
        Assert.Equal(2, apps.DownTries.Count);
        await sender.StopAsync(Ct);
    }
}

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

        // HomePort's own sign-out page, however the default port and host are written; a registered one exactly as registered.
        var withPort = Client("https://home.example.test:443/portal" + OidcHomePort.CallbackPath);
        Assert.True(OidcHomePort.AllowsPostLogout(withPort, "https://home.example.test:443/portal/signed-out"));
        Assert.True(OidcHomePort.AllowsPostLogout(withPort, "https://HOME.example.test/portal/signed-out"));
        Assert.True(OidcHomePort.AllowsPostLogout(Client("https://home.example.test" + OidcHomePort.CallbackPath), "https://home.example.test:443/signed-out"));
        Assert.False(OidcHomePort.AllowsPostLogout(withPort, "https://home.example.test:8443/portal/signed-out"));
        Assert.False(OidcHomePort.AllowsPostLogout(withPort, "https://home.example.test/portal/signed-out?next=x"));
        Assert.False(OidcHomePort.AllowsPostLogout(withPort, "https://home.example.test/other/signed-out"));
        var registered = new OidcClient { ClientId = "app", RedirectUris = ["https://app.example.test/callback"], PostLogoutRedirectUris = ["https://app.example.test/bye"] };
        Assert.True(OidcHomePort.AllowsPostLogout(registered, "https://app.example.test/bye"));
        Assert.False(OidcHomePort.AllowsPostLogout(registered, "https://app.example.test:443/bye"));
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
        apps.Forget(sid, sub, apps.Find(sid, null)!.Apps[0]);
        Assert.Equal(["grafana"], apps.Find(sid, null)!.Clients);
        // Found by username when an older broker sent no SID.
        Assert.NotNull(apps.Find(null, "jordan.langley"));
        apps.Forget(sid, sub, apps.Find(sid, null)!.Apps[0]);
        Assert.Null(apps.Find(sid, null));
    }

    [Fact]
    public void Remember_says_when_the_list_couldnt_be_saved()
    {
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcAccountApps>.Instance;
        var apps = new OidcAccountApps(File, _time, logger);
        var sub = Guid.NewGuid().ToString("D");
        Directory.CreateDirectory(File);

        Assert.False(apps.Remember("S-1-5-21-1-2-3-1100", "jordan.langley", sub, "homeport"));
        // Still kept while SHIP runs.
        Assert.NotNull(apps.Find("S-1-5-21-1-2-3-1100", null));
        // Nothing to keep without a SID.
        Assert.True(apps.Remember(null, "jordan.langley", sub, "homeport"));

        Directory.Delete(File);
        Assert.True(apps.Remember("S-1-5-21-1-2-3-1100", "jordan.langley", sub, "homeport"));
        Assert.Single(new OidcAccountApps(File, _time, logger).Find("S-1-5-21-1-2-3-1100", null)!.Apps);
    }

    [Fact]
    public void A_late_answer_never_forgets_a_newer_sign_in_to_the_same_app()
    {
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcAccountApps>.Instance;
        var apps = new OidcAccountApps(File, _time, logger);
        const string sid = "S-1-5-21-1-2-3-1100";
        var sub = Guid.NewGuid().ToString("D");
        apps.Remember(sid, "jordan.langley", sub, "homeport");
        var sent = Assert.Single(apps.Find(sid, null)!.Apps);

        // Signed in to it again while that sign-out was on its way.
        apps.Remember(sid, "jordan.langley", sub, "homeport");
        apps.Forget(sid, sub, sent);
        var newer = Assert.Single(apps.Find(sid, null)!.Apps);
        Assert.NotEqual(sent, newer);

        // The numbering carries on after a restart, so an older sign-in's number never comes back.
        var reloaded = new OidcAccountApps(File, _time, logger);
        reloaded.Remember(sid, "jordan.langley", sub, "homeport");
        reloaded.Forget(sid, sub, newer);
        Assert.Single(reloaded.Find(sid, null)!.Apps);
        reloaded.Forget(sid, sub, reloaded.Find(sid, null)!.Apps[0]);
        Assert.Null(reloaded.Find(sid, null));
    }

    private sealed class TestNavigation : Microsoft.AspNetCore.Components.NavigationManager
    {
        public TestNavigation() => Initialize("https://ship.example.test/", "https://ship.example.test/");

        protected override void NavigateToCore(string uri, Microsoft.AspNetCore.Components.NavigationOptions options)
        {
        }
    }

    private static SessionDetails Details(DateTimeOffset expiresAt) =>
        new("S-1-5-21-1-2-3-1100", "jordan.langley", "Edge on Windows", null, SignInMethods.Password, expiresAt);

    private static System.Security.Claims.ClaimsPrincipal UserOf(string portalSession) =>
        new(new System.Security.Claims.ClaimsIdentity([new System.Security.Claims.Claim(ShipClaims.PortalSession, portalSession)], "test"));

    [Fact]
    public void A_session_the_broker_turned_down_tells_no_app_even_when_it_was_still_live_or_had_run_out()
    {
        var activity = new SessionActivity(_time);
        var told = new List<SessionRecord>();
        activity.SessionsEnded += (records, _) => told.AddRange(records);
        // One that ran out (a page left open past its 8 hours), and one the broker refused while it was live here.
        activity.Start("ran-out", Details(_time.GetUtcNow().AddHours(8)));
        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("ran-out", "homeport"));
        activity.Start("refused", Details(_time.GetUtcNow().AddHours(16)));
        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("refused", "homeport"));

        // The broker answers the same for a ticket that ran out or whose key was rotated as for a disabled account.
        ShipAuthentication.EndRejectedSession(UserOf("refused"), activity, new TestNavigation());
        Assert.False(activity.IsActive("refused"));
        _time.Advance(TimeSpan.FromHours(8) + TimeSpan.FromMinutes(1));
        ShipAuthentication.EndRejectedSession(UserOf("ran-out"), activity, new TestNavigation());

        Assert.Empty(told);
    }

    [Fact]
    public void Ending_a_live_session_or_a_whole_account_tells_its_apps_and_one_that_had_run_out_doesnt()
    {
        var activity = new SessionActivity(_time);
        var told = new List<SessionRecord>();
        activity.SessionsEnded += (records, _) => told.AddRange(records);
        activity.Start("signed-out", Details(_time.GetUtcNow().AddHours(8)));
        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("signed-out", "homeport"));
        activity.Start("account", Details(_time.GetUtcNow().AddHours(8)));
        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("account", "grafana"));

        activity.End("signed-out");
        // The account itself was ended (an admin, a reset, "Wasn't me").
        activity.EndAll("S-1-5-21-1-2-3-1100", null, null);

        Assert.Equal([["homeport"], ["grafana"]], told.Select(record => record.OidcClients));

        told.Clear();
        activity.Start("old", Details(_time.GetUtcNow().AddHours(1)));
        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("old", "homeport"));
        _time.Advance(TimeSpan.FromHours(2));
        activity.End("old");
        Assert.Empty(told);
    }

    /// <summary>A session list that can't be written while <see cref="Stuck"/>.</summary>
    private sealed class StuckStore(string path) : SessionStore(path)
    {
        public bool Stuck { get; set; }

        public int Saves { get; private set; }

        public override void Save(
            IReadOnlyCollection<SessionRecord> sessions, IReadOnlyDictionary<string, DateTimeOffset> ended, DateTimeOffset? everythingEnded,
            IReadOnlyDictionary<string, DateTimeOffset> needClick)
        {
            Saves++;
            if (Stuck)
            {
                throw new IOException("The file is in use.");
            }

            base.Save(sessions, ended, everythingEnded, needClick);
        }
    }

    [Fact]
    public void An_app_isnt_recorded_as_signed_in_until_the_session_list_is_saved_with_it()
    {
        var store = new StuckStore(Path.Combine(_folder, SessionStore.FileName));
        var activity = new SessionActivity(_time, store, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionActivity>.Instance);
        activity.Start("p", Details(_time.GetUtcNow().AddHours(8)));

        store.Stuck = true;
        Assert.Equal(SessionActivity.OidcClientRecord.NotSaved, activity.AddOidcClient("p", "homeport"));
        // Asked again (the app tries again) while it still can't be saved: still not, though it's in memory now.
        Assert.Equal(SessionActivity.OidcClientRecord.NotSaved, activity.AddOidcClient("p", "homeport"));

        store.Stuck = false;
        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("p", "homeport"));
        var (saved, _, _, _) = store.Load();
        Assert.Equal(["homeport"], Assert.Single(saved).OidcClients!);
    }

    [Fact]
    public void Signing_in_again_to_an_app_the_saved_list_has_writes_nothing_after_ordinary_activity()
    {
        var store = new StuckStore(Path.Combine(_folder, SessionStore.FileName));
        var activity = new SessionActivity(_time, store, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionActivity>.Instance);
        activity.Start("p", Details(_time.GetUtcNow().AddHours(8)));
        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("p", "homeport"));

        // A request a few seconds later: its LastSeen waits for the next activity save.
        _time.Advance(TimeSpan.FromSeconds(5));
        activity.Touch("p");
        var saves = store.Saves;

        Assert.Equal(SessionActivity.OidcClientRecord.Recorded, activity.AddOidcClient("p", "homeport"));
        Assert.Equal(saves, store.Saves);
    }

    [Fact]
    public void A_full_session_list_is_read_back_whole_with_every_app_each_session_signed_in_to()
    {
        var store = new SessionStore(Path.Combine(_folder, SessionStore.FileName));
        var now = _time.GetUtcNow();
        var sessions = Enumerable.Range(0, SessionActivity.MaxSessions).Select(i => new SessionRecord(
            Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(BitConverter.GetBytes(i))), $"S-1-5-21-1111111111-2222222222-3333333333-{100000 + i}",
            $"someone.with.a.long.name{i}", "Microsoft Edge on Windows", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", SignInMethods.Password, now, now, now.AddHours(8),
            [.. Enumerable.Range(0, SessionActivity.MaxOidcClients).Select(app => $"{i:D6}-{app:D2}-".PadRight(OidcClient.MaxClientIdLength, 'x'))])).ToList();
        var marks = Enumerable.Range(0, SessionActivity.MaxEndedMarks).ToDictionary(i => $"S-1-5-21-1111111111-2222222222-3333333333-{100000 + i}", _ => now);

        store.Save(sessions, marks, now, marks);

        Assert.True(new FileInfo(store.Path).Length <= SessionStore.MaxFileBytes);
        var (loaded, ended, _, needClick) = store.Load();
        Assert.Equal(SessionActivity.MaxSessions, loaded.Count);
        Assert.Equal(sessions[^1].OidcClients, loaded[^1].OidcClients);
        Assert.All(loaded, record => Assert.Equal(SessionActivity.MaxOidcClients, record.OidcClients!.Count));
        Assert.Equal(SessionActivity.MaxEndedMarks, ended.Count);
        Assert.Equal(SessionActivity.MaxEndedMarks, needClick.Count);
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

    // A sender that isn't running: what it queues stays there to be looked at.
    private OidcBackchannelLogout Idle(SessionChains chains) => new(
        new SessionActivity(_time), new OidcAccountApps(null, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcAccountApps>.Instance), chains,
        null!, null!, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<OidcBackchannelLogout>.Instance);

    [Fact]
    public void A_chain_of_more_sign_ins_than_the_queue_holds_is_one_job_per_app_with_every_sid()
    {
        var chains = new SessionChains(null, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
        var browser = chains.Link(null, "member-0", "S-1-5-21-9-1", "jordan.langley").BrowserId;
        for (var i = 0; i < 1500; i++)
        {
            chains.Link(browser, "member-" + i, "S-1-5-21-9-1", "jordan.langley");
            chains.AddClient("member-" + i, "homeport");
        }

        chains.AddClient("member-7", "wiki");
        var sender = Idle(chains);
        sender.EnqueueChain(chains.TakeChainOf("member-1499", _ => false, out _)!);

        Assert.Equal(2, sender.Pending);
        var jobs = new List<OidcBackchannelLogout.Job>();
        while (sender.TryTake(out var job))
        {
            jobs.Add(job);
        }

        var homeport = jobs.Single(job => job.ClientId == "homeport");
        Assert.Equal(1500, homeport.Sids!.Count);
        Assert.Equal(Enumerable.Range(0, 1500).Select(i => OidcSessionIds.ForSessionRecord("member-" + i)), homeport.Sids);
        Assert.Equal(OidcSessionIds.ForSessionRecord("member-7"), jobs.Single(job => job.ClientId == "wiki").Sid);
    }

    [Fact]
    public void What_the_full_queue_has_no_room_for_waits_and_goes_in_as_room_comes()
    {
        var chains = new SessionChains(null, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
        var sender = Idle(chains);
        for (var i = 0; i < 1500; i++)
        {
            sender.EnqueueChain(new SessionChains.Chain("key-" + i, "S-1-5-21-9-" + i, "person" + i, [new SessionChains.Member("record-" + i, ["homeport"])], _time.GetUtcNow()));
        }

        Assert.Equal(1500, sender.Pending);
        var told = new List<string>();
        while (sender.TryTake(out var job))
        {
            told.Add(job.Account);
        }

        // None lost, in the order they came.
        Assert.Equal(Enumerable.Range(0, 1500).Select(i => "person" + i), told);
        Assert.Equal(0, sender.Pending);
    }

    [Fact]
    public void A_full_size_chain_in_every_app_there_can_be_waits_whole_behind_a_full_queue()
    {
        var sender = Idle(new SessionChains(null, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance));
        for (var i = 0; i < 1000; i++)
        {
            sender.EnqueueChain(new SessionChains.Chain("key-" + i, "S-1-5-21-9-" + i, "person" + i, [new SessionChains.Member("record-" + i, ["homeport"])], _time.GetUtcNow()));
        }

        // Every member given to every app: 100,000 tokens, all waiting.
        string[] apps = [.. Enumerable.Range(0, SessionActivity.MaxOidcClients).Select(app => "app-" + app)];
        sender.EnqueueChain(new SessionChains.Chain("full", FakeDirectory.Jordan.Sid, "jordan.langley",
            [.. Enumerable.Range(0, SessionChains.MaxMembers).Select(m => new SessionChains.Member("member-" + m, apps))], _time.GetUtcNow()));

        var tokens = 0;
        while (sender.TryTake(out var job))
        {
            tokens += job.Tokens;
        }

        Assert.Equal(1000 + (SessionChains.MaxMembers * SessionActivity.MaxOidcClients), tokens);
    }

    [Fact]
    public void An_account_wide_end_tells_each_app_of_each_linked_sid_even_with_no_session_left()
    {
        var chains = new SessionChains(null, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
        var browser = chains.Link(null, "record-a", FakeDirectory.Jordan.Sid, "jordan.langley").BrowserId;
        chains.AddClient("record-a", "homeport");
        chains.Link(browser, "record-b", FakeDirectory.Jordan.Sid, "jordan.langley");
        chains.AddClient("record-b", "homeport");
        chains.AddClient("record-b", "wiki");
        var sender = Idle(chains);

        // No session record is left, and the account list knows no apps: the chain still tells each app of each sid.
        sender.EnqueueAccount(FakeDirectory.Jordan.Sid, "jordan.langley", keptOne: false);

        var jobs = new List<OidcBackchannelLogout.Job>();
        while (sender.TryTake(out var job))
        {
            jobs.Add(job);
        }

        Assert.Equal(
            [OidcSessionIds.ForSessionRecord("record-a"), OidcSessionIds.ForSessionRecord("record-b")],
            jobs.Single(job => job.ClientId == "homeport").Sids);
        Assert.Equal(OidcSessionIds.ForSessionRecord("record-b"), jobs.Single(job => job.ClientId == "wiki").Sid);
        Assert.False(chains.Knows(OidcSessionIds.ForSessionRecord("record-a")));
    }

    [Fact]
    public void A_members_sid_is_worked_out_once_and_isnt_saved()
    {
        var member = new SessionChains.Member("record-a", ["homeport"]);
        Assert.Same(member.Sid, member.Sid);
        Assert.Equal(OidcSessionIds.ForSessionRecord("record-a"), (member with { Clients = [] }).Sid);
        Assert.DoesNotContain("Sid", System.Text.Json.JsonSerializer.Serialize(member), StringComparison.Ordinal);
        Assert.Equal(member.Sid, System.Text.Json.JsonSerializer.Deserialize<SessionChains.Member>(System.Text.Json.JsonSerializer.Serialize(member))!.Sid);
    }
}
