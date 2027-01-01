using System.Buffers.Text;
using System.Collections.Concurrent;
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
using Ship.Broker.Core.Settings;
using Ship.Portal.Auth;
using Ship.Portal.Oidc;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>Suite contract C30: using a portal keeps the SHIP sign-in alive (S1 to S10 and the answers table).</summary>
public class SessionActivityCallTests
{
    private const string Issuer = "https://ship.example.test";
    private const string HomePort = "https://home.example.test/portal";
    private const string Callback = HomePort + OidcHomePort.CallbackPath;
    private const string GrafanaCallback = "https://grafana.example.test/login/generic_oauth";
    private const string Secret = "session-activity-test-secret-only-not-for-production";

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    private static readonly string[] HomePortCallbacks = [Callback];
    private static readonly string[] GrafanaCallbacks = [GrafanaCallback];
    private static readonly string[] Everyone = ["everyone"];

    private readonly FakeTimeProvider _time = new(DateTimeOffset.UtcNow);

    private static string Policy(bool homeport = true, bool grafana = true) => System.Text.Json.JsonSerializer.Serialize(new
    {
        OidcClients = new
        {
            Issuer,
            Clients = new object[]
            {
                new
                {
                    ClientId = "homeport", Name = "HomePort", RedirectUris = HomePortCallbacks, AllowedGroups = Everyone,
                    HomePortal = true, ClientSecretHash = OidcClientSecrets.Hash(Secret), SessionActivity = homeport,
                },
                new
                {
                    ClientId = "grafana", Name = "Grafana", RedirectUris = GrafanaCallbacks, AllowedGroups = Everyone,
                    ClientSecretHash = OidcClientSecrets.Hash(Secret), SessionActivity = grafana,
                },
            },
        },
    });

    private sealed class FakeApp : HttpMessageHandler
    {
        public ConcurrentQueue<string> Sids { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var token = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken))["logout_token"].ToString();
            if (Claims(token)["sid"] is { } sid)
            {
                Sids.Enqueue(sid.GetValue<string>());
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private async Task<(PortalWithBroker Portal, InMemoryPolicyFile File, FakeApp App)> StartAsync(bool homeport = true)
    {
        var file = new InMemoryPolicyFile(Policy(homeport));
        var app = new FakeApp();
        var portal = await PortalWithBroker.StartAsync(_time, policyFile: file,
            brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()),
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", Issuer))
            {
                TestServices = services =>
                {
                    services.AddSingleton<TimeProvider>(_time);
                    services.AddHttpClient(OidcBackchannelLogout.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => app);
                },
            });
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Guid.Parse("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11") });
        return (portal, file, app);
    }

    private static JsonObject Claims(string token) => JsonNode.Parse(Base64Url.DecodeFromChars(token.Split('.')[1]))!.AsObject();

    private static async Task SignInAsync(HttpClient browser, string account = "jordan.langley") =>
        (await PortalWithBroker.PostSignInAsync(browser, account, FakeDirectory.Password)).Dispose();

    private static async Task<HttpClient> SignedInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        await SignInAsync(browser);
        return browser;
    }

    // "Sign in with SHIP" for an app, all the way: the token response the app gets.
    private static async Task<JsonObject> SignInToAppAsync(PortalWithBroker portal, HttpClient browser, string client = "homeport")
    {
        var callback = client == "homeport" ? Callback : GrafanaCallback;
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var authorize = QueryHelpers.AddQueryString(OidcEndpoints.AuthorizePath, new Dictionary<string, string?>
        {
            ["response_type"] = "code", ["client_id"] = client, ["redirect_uri"] = callback, ["scope"] = "openid", ["state"] = "state", ["nonce"] = "nonce",
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ["code_challenge_method"] = "S256",
        });
        var page = await browser.GetStringAsync(new Uri(authorize, UriKind.Relative), Ct);
        var refresh = Regex.Match(page, "<meta http-equiv=\"refresh\" content=\"0;url=([^\"]+)\" />");
        Assert.True(refresh.Success, page);
        using var app = portal.Factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = QueryHelpers.ParseQuery(new Uri(WebUtility.HtmlDecode(refresh.Groups[1].Value)).Query).TryGetValue("code", out var code) ? code.ToString() : throw new InvalidOperationException(refresh.Groups[1].Value),
                ["redirect_uri"] = callback, ["code_verifier"] = verifier,
            }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{client}:{Secret}")));
        using var response = await app.SendAsync(request, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!.AsObject();
    }

    private static async Task<string> SidAsync(PortalWithBroker portal, HttpClient browser, string client = "homeport") =>
        Claims((await SignInToAppAsync(portal, browser, client))["id_token"]!.GetValue<string>())["sid"]!.GetValue<string>();

    private static async Task<HttpResponseMessage> TokenAsync(PortalWithBroker portal, string scope = "ship.session.activity", string client = "homeport")
    {
        using var app = portal.Factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(OidcEndpoints.TokenPath, UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["scope"] = scope }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{client}:{Secret}")));
        return await app.SendAsync(request, Ct);
    }

    private static async Task<string> ActivityTokenAsync(PortalWithBroker portal, string client = "homeport")
    {
        using var response = await TokenAsync(portal, client: client);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(Ct))!;
        Assert.Equal("ship.session.activity", body["scope"]!.GetValue<string>());
        return body["access_token"]!.GetValue<string>();
    }

    private static string Body(params (string Sid, DateTimeOffset At)[] sessions) => new JsonObject
    {
        ["version"] = 1,
        ["sessions"] = new JsonArray([.. sessions.Select(session => (JsonNode)new JsonObject
        {
            ["sid"] = session.Sid, ["at"] = session.At.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", System.Globalization.CultureInfo.InvariantCulture),
        })]),
    }.ToJsonString();

    private static async Task<HttpResponseMessage> PostAsync(
        PortalWithBroker portal, string? token, string body, string type = "application/json", HttpClient? from = null, string path = SessionActivityEndpoints.Path)
    {
        using var own = from is null ? portal.Factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false }) : null;
        var app = from ?? own!;
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(path, UriKind.Relative))
        {
            Content = new StringContent(body, Encoding.UTF8, type),
        };
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await app.SendAsync(request, Ct);
    }

    private static SessionRecord Only(PortalWithBroker portal) =>
        Assert.Single(portal.Factory.Services.GetRequiredService<SessionActivity>().ListFor(FakeDirectory.Jordan.Sid));

    private static IReadOnlyList<SessionRecord> Live(PortalWithBroker portal) =>
        portal.Factory.Services.GetRequiredService<SessionActivity>().ListFor(FakeDirectory.Jordan.Sid);

    private static async Task<IReadOnlyList<string>> ReceivedAsync(FakeApp app, int count)
    {
        for (var i = 0; i < 100 && app.Sids.Count < count; i++)
        {
            await Task.Delay(50, Ct);
        }

        await Task.Delay(200, Ct);
        return [.. app.Sids];
    }

    private static async Task SignOutAsync(HttpClient browser, string from = "/me")
    {
        var page = await browser.GetStringAsync(new Uri(from, UriKind.Relative), Ct);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"|name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        Assert.True(token.Success, "no antiforgery token on " + from);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/auth/signout", UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = token.Groups[1].Success ? token.Groups[1].Value : token.Groups[2].Value,
            }),
        };
        (await browser.SendAsync(request, Ct)).Dispose();
    }

    [Fact]
    public async Task S1_S4_a_live_session_SHIP_gave_this_app_moves_its_idle_timer_only_and_no_further_than_now()
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        var sid = await SidAsync(portal, browser);
        var before = Only(portal);

        _time.Advance(TimeSpan.FromMinutes(20));
        var token = await ActivityTokenAsync(portal);
        using var moved = await PostAsync(portal, token, Body((sid, _time.GetUtcNow() - TimeSpan.FromMinutes(1))));
        _time.Advance(TimeSpan.FromMinutes(20));

        Assert.Equal(HttpStatusCode.NoContent, moved.StatusCode);
        var after = Only(portal);
        Assert.Equal(_time.GetUtcNow() - TimeSpan.FromMinutes(21), after.LastSeen);
        // S4: the sign-in time (what "Confirm it's you" and "Where you're signed in" go by) and the absolute end don't move.
        Assert.Equal(before.SignedInAt, after.SignedInAt);
        Assert.Equal(before.ExpiresAt, after.ExpiresAt);
    }

    [Fact]
    public async Task S5_an_at_in_the_future_counts_as_now_and_one_more_than_5_minutes_old_moves_nothing()
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        var sid = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(10));
        var token = await ActivityTokenAsync(portal);
        var seen = Only(portal).LastSeen;
        (await PostAsync(portal, token, Body((sid, _time.GetUtcNow() - TimeSpan.FromMinutes(6))))).Dispose();
        Assert.Equal(seen, Only(portal).LastSeen);

        (await PostAsync(portal, token, Body((sid, _time.GetUtcNow() + TimeSpan.FromHours(1))))).Dispose();
        Assert.Equal(_time.GetUtcNow(), Only(portal).LastSeen);
    }

    [Fact]
    public async Task S2_S7_another_apps_sid_an_unknown_one_and_an_ended_one_move_nothing_with_the_same_answer()
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        var homeportSid = await SidAsync(portal, browser);
        using var other = await SignedInAsync(portal);
        var grafanaOnly = await SidAsync(portal, other, "grafana");
        using var ended = await SignedInAsync(portal);
        var endedSid = await SidAsync(portal, ended);
        await SignOutAsync(ended);
        _time.Advance(TimeSpan.FromMinutes(10));
        var grafana = await ActivityTokenAsync(portal, "grafana");
        var homeport = await ActivityTokenAsync(portal);
        var seen = Live(portal).ToDictionary(session => session.Id, session => session.LastSeen);
        var now = _time.GetUtcNow();
        var unknown = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

        var answers = new List<HttpResponseMessage>
        {
            await PostAsync(portal, grafana, Body((homeportSid, now))),
            await PostAsync(portal, homeport, Body((grafanaOnly, now))),
            await PostAsync(portal, homeport, Body((unknown, now))),
            await PostAsync(portal, homeport, Body((endedSid, now))),
            await PostAsync(portal, homeport, Body(("not a sid", now))),
        };

        Assert.All(Live(portal), session => Assert.Equal(seen[session.Id], session.LastSeen));
        Assert.Equal(2, Live(portal).Count);
        foreach (var answer in answers)
        {
            Assert.Equal(HttpStatusCode.NoContent, answer.StatusCode);
            Assert.Empty(await answer.Content.ReadAsByteArrayAsync(Ct));
            Assert.False(answer.Headers.Contains("Set-Cookie"));
            Assert.False(answer.Headers.Contains("Access-Control-Allow-Origin"));
            Assert.Equal("no-store", answer.Headers.CacheControl?.ToString());
            answer.Dispose();
        }
    }

    [Fact]
    public async Task S3_the_session_never_lasts_past_its_absolute_end()
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        var sid = await SidAsync(portal, browser);
        var end = Only(portal).ExpiresAt;

        while (_time.GetUtcNow() < end + TimeSpan.FromMinutes(30))
        {
            _time.Advance(TimeSpan.FromMinutes(25));
            var token = await ActivityTokenAsync(portal);
            (await PostAsync(portal, token, Body((sid, _time.GetUtcNow())))).Dispose();
            if (_time.GetUtcNow() < end)
            {
                Assert.Single(Live(portal));
            }
        }

        Assert.Empty(Live(portal));
    }

    [Fact]
    public async Task S6_without_the_scope_403_turned_off_404_and_over_20_calls_a_minute_429()
    {
        var (portal, file, _) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        var userInfoToken = (await SignInToAppAsync(portal, browser))["access_token"]!.GetValue<string>();
        var token = await ActivityTokenAsync(portal);
        var body = Body((Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), _time.GetUtcNow()));

        using var noToken = await PostAsync(portal, null, body);
        using var badToken = await PostAsync(portal, "not-a-token", body);
        using var otherScope = await PostAsync(portal, userInfoToken, body);
        Assert.Equal(HttpStatusCode.Unauthorized, noToken.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, badToken.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, otherScope.StatusCode);

        var answers = new List<HttpStatusCode>();
        for (var i = 0; i <= SessionActivityLimiter.PerClient; i++)
        {
            using var answer = await PostAsync(portal, token, body);
            answers.Add(answer.StatusCode);
            if (answer.StatusCode == HttpStatusCode.TooManyRequests)
            {
                Assert.Equal("60", answer.Headers.RetryAfter?.ToString());
            }
        }

        Assert.All(answers[..^1], status => Assert.Equal(HttpStatusCode.NoContent, status));
        Assert.Equal(HttpStatusCode.TooManyRequests, answers[^1]);

        // Turned off for the app: its token stops at once, and it gets no new one.
        _time.Advance(TimeSpan.FromMinutes(1));
        file.Edit(Policy(homeport: false));
        using var off = await PostAsync(portal, token, body);
        using var noNewToken = await TokenAsync(portal);
        Assert.Equal(HttpStatusCode.NotFound, off.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, noNewToken.StatusCode);
        Assert.Equal("unauthorized_client", JsonNode.Parse(await noNewToken.Content.ReadAsStringAsync(Ct))!["error"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("{\"version\":2,\"sessions\":[]}", "unsupported_version")]
    [InlineData("{\"sessions\":[]}", "invalid_request")]
    [InlineData("[]", "invalid_request")]
    [InlineData("not json", "invalid_request")]
    [InlineData("{\"version\":1,\"sessions\":[{\"sid\":\"x\"}]}", "invalid_request")]
    [InlineData("{\"version\":1,\"sessions\":[{\"sid\":\"x\",\"at\":\"yesterday\"}]}", "invalid_request")]
    [InlineData("{\"version\":1,\"sessions\":[{\"sid\":\"x\",\"at\":\"2027-01-01T12:00:00+02:00\"}]}", "invalid_request")]
    [InlineData("{\"version\":1,\"sessions\":[{\"sid\":\"x\",\"at\":\"2027-01-01T12:00:00\"}]}", "invalid_request")]
    public async Task Anything_but_the_contracts_body_is_a_400(string body, string error)
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        var token = await ActivityTokenAsync(portal);

        using var answer = await PostAsync(portal, token, body);

        Assert.Equal(HttpStatusCode.BadRequest, answer.StatusCode);
        Assert.Equal(error, JsonNode.Parse(await answer.Content.ReadAsStringAsync(Ct))!["error"]!.GetValue<string>());
    }

    [Fact]
    public async Task Over_100_sessions_or_32_KiB_or_another_type_is_a_400_and_100_is_fine()
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        var token = await ActivityTokenAsync(portal);
        var now = _time.GetUtcNow();
        (string, DateTimeOffset)[] Sessions(int count) => [.. Enumerable.Range(0, count).Select(_ => (Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), now))];

        using var hundred = await PostAsync(portal, token, Body(Sessions(100)));
        using var more = await PostAsync(portal, token, Body(Sessions(101)));
        using var big = await PostAsync(portal, token, "{\"version\":1,\"sessions\":[],\"pad\":\"" + new string('x', 33 * 1024) + "\"}");
        using var form = await PostAsync(portal, token, Body(Sessions(1)), "text/plain");

        Assert.Equal(HttpStatusCode.NoContent, hundred.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, more.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, big.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, form.StatusCode);
    }

    [Fact]
    public async Task The_discovery_document_lists_the_scope_and_the_path()
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        using var client = portal.Factory.CreateClient();

        var discovery = JsonNode.Parse(await client.GetStringAsync(new Uri("/.well-known/openid-configuration", UriKind.Relative), Ct))!;

        Assert.Contains("ship.session.activity", discovery["scopes_supported"]!.AsArray().Select(scope => scope!.GetValue<string>()));
        Assert.Equal(Issuer + SessionActivityEndpoints.Path, discovery["ship_session_activity_endpoint"]!.GetValue<string>());
    }

    [Fact]
    public async Task S8_after_another_person_signs_in_in_the_same_browser_the_earlier_sid_moves_nothing_and_is_signed_out()
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        portal.Directory.Add("1300", "casey.other", null);
        using var browser = await SignedInAsync(portal);
        var sid = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(31));

        await SignInAsync(browser, "casey.other");
        var sent = await ReceivedAsync(app, 1);
        var token = await ActivityTokenAsync(portal);
        (await PostAsync(portal, token, Body((sid, _time.GetUtcNow())))).Dispose();

        Assert.Equal([sid], sent);
        Assert.Empty(Live(portal));
    }

    [Fact]
    public async Task S8_a_live_earlier_session_of_another_person_ends_when_someone_else_signs_in_in_its_browser()
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        portal.Directory.Add("1300", "casey.other", null);
        using var browser = await SignedInAsync(portal);
        var sid = await SidAsync(portal, browser);

        await SignInAsync(browser, "casey.other");
        var sent = await ReceivedAsync(app, 1);

        Assert.Equal([sid], sent);
        Assert.Empty(Live(portal));
    }

    [Fact]
    public async Task S9_after_the_same_person_signs_in_again_no_logout_token_and_the_earlier_sid_moves_the_new_session()
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        var earlier = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(31));

        await SignInAsync(browser);
        _time.Advance(TimeSpan.FromMinutes(20));
        var token = await ActivityTokenAsync(portal);
        (await PostAsync(portal, token, Body((earlier, _time.GetUtcNow())))).Dispose();
        _time.Advance(TimeSpan.FromMinutes(20));

        Assert.Empty(await ReceivedAsync(app, 1));
        var session = Only(portal);
        Assert.Equal(_time.GetUtcNow() - TimeSpan.FromMinutes(20), session.LastSeen);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task S10_a_real_end_signs_every_sid_of_the_chain_out_of_each_app_it_was_given(bool byAdmin)
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        var a = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(5));
        await SignInAsync(browser);
        var b = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(31));
        await SignInAsync(browser);
        var c = await SidAsync(portal, browser);
        Assert.Empty(await ReceivedAsync(app, 1));

        if (byAdmin)
        {
            portal.Factory.Services.GetRequiredService<SessionActivity>().EndAll(FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName, null);
        }
        else
        {
            await SignOutAsync(browser);
        }

        var sent = await ReceivedAsync(app, 3);
        Assert.Equal(new[] { a, b, c }.Order(), sent.Where(sid => sid is not null).Order());
        Assert.Empty(Live(portal));
    }

    [Fact]
    public void Ending_an_earlier_sign_in_while_the_newest_goes_on_takes_only_it_out_and_ending_the_newest_ends_the_chain()
    {
        var path = Path.Combine(Path.GetTempPath(), "ship-chains-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var chains = new SessionChains(path, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
            var first = chains.Link(null, "record-a", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
            chains.AddClient("record-a", "homeport");
            chains.Link(first.BrowserId, "record-b", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
            chains.AddClient("record-b", "homeport");
            var sidA = Ship.Channel.OidcSessionIds.ForSessionRecord("record-a");

            // The earlier one signed out on its own, the newest going on: only it leaves, and its sid stands for nothing now.
            var left = chains.TakeChainOf("record-a", id => id == "record-b", out var goesOn);
            Assert.True(goesOn);
            Assert.Equal(["record-a"], left!.Members.Select(member => member.RecordId));
            Assert.Null(chains.NewestFor(sidA, "homeport"));
            Assert.False(chains.Knows(sidA));
            Assert.Equal("record-b", chains.NewestFor(Ship.Channel.OidcSessionIds.ForSessionRecord("record-b"), "homeport"));

            // Signing out of the newest, with an earlier one still open, ends the whole chain.
            chains.Link(first.BrowserId, "record-c", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
            var chain = chains.TakeChainOf("record-c", _ => true, out goesOn);
            Assert.False(goesOn);
            Assert.NotNull(chain);
            Assert.Equal(["record-b", "record-c"], chain.Members.Select(member => member.RecordId));
            Assert.False(chains.Knows(Ship.Channel.OidcSessionIds.ForSessionRecord("record-b")));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task A_cookie_sent_along_is_ignored_so_no_cookie_is_set_and_only_the_named_sessions_move()
    {
        var (portal, _, _) = await StartAsync();
        await using var _portal = portal;
        using var browser = await SignedInAsync(portal);
        await SidAsync(portal, browser);
        var seen = Only(portal).LastSeen;
        _time.Advance(TimeSpan.FromMinutes(10));
        var token = await ActivityTokenAsync(portal);

        // The browser's live session cookie comes along: it isn't touched, and nothing is renewed.
        using var live = await PostAsync(portal, token, Body((Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), _time.GetUtcNow())), from: browser);
        Assert.Equal(HttpStatusCode.NoContent, live.StatusCode);
        Assert.False(live.Headers.Contains("Set-Cookie"));
        Assert.Equal(seen, Only(portal).LastSeen);

        // Gone idle: no cookie is deleted either.
        _time.Advance(SessionActivity.IdleTimeout);
        token = await ActivityTokenAsync(portal);
        using var idle = await PostAsync(portal, token, Body((Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), _time.GetUtcNow())), from: browser);
        Assert.Equal(HttpStatusCode.NoContent, idle.StatusCode);
        Assert.False(idle.Headers.Contains("Set-Cookie"));

        // Also with a trailing slash, which routing takes as the same address.
        token = await ActivityTokenAsync(portal);
        using var slash = await PostAsync(portal, token, Body((Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), _time.GetUtcNow())), from: browser,
            path: SessionActivityEndpoints.Path + "/");
        Assert.Equal(HttpStatusCode.NoContent, slash.StatusCode);
        Assert.False(slash.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task A_password_change_that_keeps_its_session_ends_and_tells_every_other_sign_in_of_the_chain_even_gone_ones()
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        var activity = portal.Factory.Services.GetRequiredService<SessionActivity>();
        using var browser = await SignedInAsync(portal);
        var a = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(31));
        await SignInAsync(browser);
        var b = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(1));
        // Signed in again while b's session is open: the kept session isn't the chain's newest.
        await SignInAsync(browser);
        var n = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(1));
        using var other = await SignedInAsync(portal);
        var c = await SidAsync(portal, other);
        var records = Live(portal).OrderBy(record => record.SignedInAt).ToList();
        Assert.Equal(3, records.Count);
        var kept = records[0];

        // What SessionActivity.EndAll does when it keeps the session the change was made from: ends the others, names the kept one.
        foreach (var record in records.Skip(1))
        {
            activity.EndRecord(record.Id, tellApps: false);
        }

        portal.Factory.Services.GetRequiredService<OidcBackchannelLogout>().Enqueue(
            [.. records.Skip(1)], new SessionActivity.KeptSession(kept.Id, FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName));
        var sent = await ReceivedAsync(app, 3);

        // a had long gone idle (no longer in the session list), n was newer than the kept session, c was another browser's.
        Assert.Equal(new[] { a, n, c }.Order(), sent.Order());
        Assert.Equal(kept.Id, Assert.Single(Live(portal)).Id);
        Assert.Equal(Ship.Channel.OidcSessionIds.ForSessionRecord(kept.Id), b);
        // The kept session stays in its chain, alone: its own sid still moves it.
        var chains = portal.Factory.Services.GetRequiredService<SessionChains>();
        Assert.Equal(kept.Id, chains.NewestFor(b, "homeport"));
        Assert.False(chains.Knows(a));
    }

    [Fact]
    public void An_account_wide_end_that_keeps_a_session_names_it_even_with_nothing_else_open()
    {
        var activity = new SessionActivity(_time);
        var heard = new List<(int Ended, SessionActivity.KeptSession? Kept)>();
        activity.SessionsEnded += (ended, kept) => heard.Add((ended.Count, kept));
        var details = new SessionDetails(FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName, "test", null, "password", _time.GetUtcNow().AddHours(8));
        activity.Start("portal-session-kept", details);

        activity.EndAll(FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName, "portal-session-kept");

        var (ended, kept) = Assert.Single(heard);
        Assert.Equal(0, ended);
        Assert.Equal(SessionActivity.IdOf("portal-session-kept"), kept!.RecordId);
        Assert.Equal(FakeDirectory.Jordan.Sid, kept.AccountSid);
    }

    [Fact]
    public void Chains_keep_every_member_under_30_days_and_making_room_never_takes_the_browser_signing_in()
    {
        var chains = new SessionChains(null, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
        var own = chains.Link(null, "own-0", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
        for (var i = 1; i <= 150; i++)
        {
            chains.Link(own.BrowserId, "own-" + i, FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
        }

        // More than 100 sign-ins: the first is still linked.
        chains.AddClient("own-0", "homeport");
        Assert.Equal("own-150", chains.NewestFor(Ship.Channel.OidcSessionIds.ForSessionRecord("own-0"), "homeport"));

        // The oldest chain of all, with the list full when its browser signs in again.
        _time.Advance(TimeSpan.FromMinutes(1));
        for (var i = 1; i < SessionChains.MaxChains; i++)
        {
            chains.Link(null, "other-" + i, "S-1-5-21-9-" + i, "other" + i);
        }

        chains.AddClient("other-1", "homeport");
        _time.Advance(TimeSpan.FromMinutes(1));
        chains.Link(own.BrowserId, "own-151", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
        Assert.Equal("own-151", chains.NewestFor(Ship.Channel.OidcSessionIds.ForSessionRecord("own-0"), "homeport"));
        // Nobody else made room for it either: it needed none.
        Assert.True(chains.Knows(Ship.Channel.OidcSessionIds.ForSessionRecord("other-1")));

        // A new browser makes room: the oldest chain goes, now not this one.
        chains.Link(null, "newcomer", "S-1-5-21-9-99999", "newcomer");
        Assert.False(chains.Knows(Ship.Channel.OidcSessionIds.ForSessionRecord("other-1")));
        Assert.True(chains.Knows(Ship.Channel.OidcSessionIds.ForSessionRecord("own-0")));
    }

    [Fact]
    public void A_full_list_of_linked_sign_ins_is_saved_and_read_back_and_a_bigger_one_is_refused()
    {
        var path = Path.Combine(Path.GetTempPath(), "ship-chains-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            // As full as it gets: every chain there may be, every member there may be, one member per chain in every app.
            var perChain = SessionChains.MaxAllMembers / SessionChains.MaxChains;
            string[] apps = [.. Enumerable.Range(0, SessionActivity.MaxOidcClients).Select(app => "app-" + app)];
            var full = Enumerable.Range(0, SessionChains.MaxChains).Select(c => new SessionChains.Chain(
                Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes("chain-" + c))), "S-1-5-21-9-" + c, "user" + c,
                [.. Enumerable.Range(0, perChain).Select(m => new SessionChains.Member($"r{c}-{m}", m == 0 ? apps : []))], _time.GetUtcNow())).ToList();
            File.WriteAllBytes(path, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(full));
            var logs = new Microsoft.Extensions.Logging.Testing.FakeLogCollector();
            var chains = new SessionChains(path, _time, new Microsoft.Extensions.Logging.Testing.FakeLogger<SessionChains>(logs));

            // Saved through the list itself (one more app on one member), then read back.
            Assert.True(chains.AddClient("r0-1", "app-0"), string.Join("; ", logs.GetSnapshot().Select(log => log.Exception?.Message)));
            Assert.True(new FileInfo(path).Length <= SessionChains.MaxFileBytes);
            var read = new SessionChains(path, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
            Assert.Equal($"r{SessionChains.MaxChains - 1}-{perChain - 1}",
                read.NewestFor(Ship.Channel.OidcSessionIds.ForSessionRecord($"r{SessionChains.MaxChains - 1}-0"), "app-0"));

            // A save that would be bigger than it can be read back with is refused, and the older file isn't left to be trusted.
            Assert.False(read.AddClient("r0-2", new string('x', (int)SessionChains.MaxFileBytes)));
            Assert.False(File.Exists(path));

            // A file bigger than that isn't read.
            File.WriteAllBytes(path, new byte[SessionChains.MaxFileBytes + 1]);
            var tooBig = new SessionChains(path, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
            Assert.False(tooBig.Knows(Ship.Channel.OidcSessionIds.ForSessionRecord("r0-0")));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void An_app_recorded_on_a_chain_that_couldnt_be_saved_is_refused_the_sign_in()
    {
        var directory = Path.Combine(Path.GetTempPath(), "ship-chains-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            // A folder where the file should be: every save fails.
            var path = Path.Combine(directory, "chains.json");
            Directory.CreateDirectory(path);
            var chains = new SessionChains(path, _time, Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance);
            chains.Link(null, "record-a", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);

            Assert.False(chains.AddClient("record-a", "homeport"));
            // Kept in memory meanwhile, and asked again it tries to save again.
            Assert.False(chains.AddClient("record-a", "homeport"));
            Assert.True(chains.Knows(Ship.Channel.OidcSessionIds.ForSessionRecord("record-a")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void A_removal_that_couldnt_be_saved_leaves_nothing_a_restart_would_trust()
    {
        var directory = Path.Combine(Path.GetTempPath(), "ship-chains-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "session-chains.json");
        try
        {
            var log = Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance;
            string Sid(string record) => Ship.Channel.OidcSessionIds.ForSessionRecord(record);

            // The file can't be removed: a failed save marks it as not current.
            var chains = new SessionChains(path, _time, log) { DeleteFile = _ => throw new IOException("Held by something else.") };
            var browser = chains.Link(null, "record-a", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName).BrowserId;
            chains.Link(browser, "record-b", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
            Assert.True(chains.AddClient("record-a", "homeport"));
            // A save that fails (too big to be read back), in place of the removal's own.
            Assert.False(chains.AddClient("record-b", new string('x', (int)SessionChains.MaxFileBytes)));
            Assert.True(File.Exists(path));
            Assert.True(File.Exists(SessionChains.StaleMarkerPath(path)));
            chains.DropAccount(FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);

            // After a restart, the old links aren't read: an ended sid renews nothing.
            var restarted = new SessionChains(path, _time, log);
            Assert.False(restarted.Knows(Sid("record-a")));
            Assert.Null(restarted.NewestFor(Sid("record-a"), "homeport"));

            // A save that works makes the file current again.
            restarted.Link(null, "record-c", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
            Assert.False(File.Exists(SessionChains.StaleMarkerPath(path)));
            Assert.True(new SessionChains(path, _time, log).Knows(Sid("record-c")));

            // When the file can be removed, a failed save removes it.
            Assert.False(restarted.AddClient("record-c", new string('x', (int)SessionChains.MaxFileBytes)));
            Assert.False(File.Exists(path));
            Assert.False(new SessionChains(path, _time, log).Knows(Sid("record-c")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void A_file_written_while_the_marker_stays_is_still_ignored_and_the_save_still_counts()
    {
        var directory = Path.Combine(Path.GetTempPath(), "ship-chains-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "session-chains.json");
        try
        {
            var log = Microsoft.Extensions.Logging.Abstractions.NullLogger<SessionChains>.Instance;
            string Sid(string record) => Ship.Channel.OidcSessionIds.ForSessionRecord(record);
            File.WriteAllBytes(SessionChains.StaleMarkerPath(path), []);

            // The marker can't be removed: the save that worked still counts, and its file stays.
            var held = new SessionChains(path, _time, log) { DeleteFile = _ => throw new IOException("Held by something else.") };
            held.Link(null, "record-a", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
            Assert.True(held.AddClient("record-a", "homeport"));
            Assert.True(File.Exists(path));
            Assert.True(File.Exists(SessionChains.StaleMarkerPath(path)));

            // Written after the marker, but the marker stands: the next start still doesn't read it.
            Assert.False(new SessionChains(path, _time, log).Knows(Sid("record-a")));

            // The next save tries again, and once the marker goes the file is read.
            var free = new SessionChains(path, _time, log);
            free.Link(null, "record-b", FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName);
            Assert.False(File.Exists(SessionChains.StaleMarkerPath(path)));
            Assert.True(new SessionChains(path, _time, log).Knows(Sid("record-b")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task Signing_out_an_earlier_linked_sign_in_tells_its_apps_and_its_sid_no_longer_moves_the_newest()
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        var activity = portal.Factory.Services.GetRequiredService<SessionActivity>();
        var chains = portal.Factory.Services.GetRequiredService<SessionChains>();
        using var browser = await SignedInAsync(portal);
        var a = await SidAsync(portal, browser);
        _time.Advance(TimeSpan.FromMinutes(1));
        await SignInAsync(browser);
        var b = await SidAsync(portal, browser);
        var records = Live(portal).OrderBy(record => record.SignedInAt).ToList();
        Assert.Equal(2, records.Count);

        // Signed out of A alone (the sessions card), B going on.
        Assert.True(activity.EndOne(FakeDirectory.Jordan.Sid, records[0].Id));

        Assert.Equal([a], await ReceivedAsync(app, 1));
        Assert.False(chains.Knows(a));
        Assert.Null(chains.NewestFor(a, "homeport"));
        Assert.Equal(records[1].Id, chains.NewestFor(b, "homeport"));
        Assert.Equal(records[1].Id, Assert.Single(Live(portal)).Id);
    }

    [Fact]
    public async Task Signing_out_an_earlier_linked_sign_in_that_went_idle_still_tells_its_apps_and_unlinks_it()
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        var activity = portal.Factory.Services.GetRequiredService<SessionActivity>();
        var chains = portal.Factory.Services.GetRequiredService<SessionChains>();
        using var browser = await SignedInAsync(portal);
        var a = await SidAsync(portal, browser);
        var earlier = Only(portal).Id;

        // B signs in after A, and is used on while A, as an earlier sign-in of a chain usually does, goes idle.
        _time.Advance(TimeSpan.FromMinutes(1));
        await SignInAsync(browser);
        var b = await SidAsync(portal, browser);
        var newest = Live(portal).OrderBy(record => record.SignedInAt).Last().Id;
        _time.Advance(TimeSpan.FromMinutes(20));
        (await browser.GetAsync(new Uri("/", UriKind.Relative), Ct)).Dispose();
        _time.Advance(TimeSpan.FromMinutes(15));
        Assert.Equal(newest, Only(portal).Id);
        Assert.Equal(newest, chains.NewestFor(a, "homeport"));

        // Signed out of A on purpose: told, and A's sid moves nothing now.
        Assert.True(activity.EndOne(FakeDirectory.Jordan.Sid, earlier));

        Assert.Equal([a], await ReceivedAsync(app, 1));
        Assert.False(chains.Knows(a));
        Assert.Null(chains.NewestFor(a, "homeport"));
        Assert.Equal(newest, chains.NewestFor(b, "homeport"));
        Assert.Equal(newest, Only(portal).Id);
    }

    [Fact]
    public void A_burst_of_refused_calls_is_one_log_now_and_one_summary_at_the_end_of_the_minute()
    {
        var limiter = new SessionActivityLimiter(_time);
        var logs = new Microsoft.Extensions.Logging.Testing.FakeLogCollector();
        var logger = new Microsoft.Extensions.Logging.Testing.FakeLogger(logs);
        for (var i = 0; i < 20; i++)
        {
            limiter.Refused(Microsoft.AspNetCore.Http.StatusCodes.Status401Unauthorized, logger);
        }

        Assert.Equal(["Session activity calls refused lately: 1 x 401."], logs.GetSnapshot().Select(log => log.Message));

        // Nothing else is refused: the rest is logged at the end of the minute anyway, once.
        _time.Advance(TimeSpan.FromSeconds(59));
        Assert.Single(logs.GetSnapshot());
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal("Session activity calls refused lately: 19 x 401.", logs.GetSnapshot()[^1].Message);
        _time.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(2, logs.GetSnapshot().Count);

        // And the once-a-minute limit holds after it: the next refusal within the minute waits for its end.
        limiter.Refused(Microsoft.AspNetCore.Http.StatusCodes.Status403Forbidden, logger);
        Assert.Equal(3, logs.GetSnapshot().Count);
        limiter.Refused(Microsoft.AspNetCore.Http.StatusCodes.Status403Forbidden, logger);
        Assert.Equal(3, logs.GetSnapshot().Count);
        _time.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal("Session activity calls refused lately: 1 x 403.", logs.GetSnapshot()[^1].Message);
    }

    [Fact]
    public void A_flush_that_comes_due_just_after_a_refusal_logged_waits_out_the_new_minute()
    {
        var limiter = new SessionActivityLimiter(_time);
        var logs = new Microsoft.Extensions.Logging.Testing.FakeLogCollector();
        var logger = new Microsoft.Extensions.Logging.Testing.FakeLogger(logs);
        limiter.Refused(Microsoft.AspNetCore.Http.StatusCodes.Status401Unauthorized, logger);
        _time.Advance(TimeSpan.FromSeconds(60));

        // At 60 s a refusal logs (it got the lock first), and another is left pending after it.
        limiter.Refused(Microsoft.AspNetCore.Http.StatusCodes.Status401Unauthorized, logger);
        limiter.Refused(Microsoft.AspNetCore.Http.StatusCodes.Status429TooManyRequests, logger);
        Assert.Equal(2, logs.GetSnapshot().Count);

        // The earlier minute's flush, coming due just after: it logs nothing now, and once at the end of the new minute.
        _time.Advance(TimeSpan.FromMilliseconds(1));
        limiter.Flush(logger);
        Assert.Equal(2, logs.GetSnapshot().Count);
        _time.Advance(TimeSpan.FromSeconds(59.998));
        Assert.Equal(2, logs.GetSnapshot().Count);
        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.Equal("Session activity calls refused lately: 1 x 429.", logs.GetSnapshot()[^1].Message);
        _time.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(3, logs.GetSnapshot().Count);
    }

    [Fact]
    public async Task Signing_out_after_the_session_ran_out_still_ends_the_browsers_linked_sign_ins()
    {
        var (portal, _, app) = await StartAsync();
        await using var _portal = portal;
        var chains = portal.Factory.Services.GetRequiredService<SessionChains>();
        using var browser = await SignedInAsync(portal);
        var a = await SidAsync(portal, browser);

        // The session runs out (idle, then past its 8 hours); the person signs out from the page still open.
        _time.Advance(TimeSpan.FromHours(9));
        Assert.Empty(Live(portal));
        await SignOutAsync(browser, ShipAuthentication.SignInPath);

        Assert.Equal([a], await ReceivedAsync(app, 1));
        Assert.False(chains.Knows(a));

        // Signing in again as the same person starts afresh: the old sid moves nothing.
        await SignInAsync(browser);
        Assert.False(chains.Knows(a));
        Assert.Null(chains.NewestFor(a, "homeport"));
    }
}
