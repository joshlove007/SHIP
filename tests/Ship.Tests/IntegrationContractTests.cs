using System.Net;
using System.Net.Http.Headers;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Oidc;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>
/// What other apps may rely on (docs/integration-contract.md, contract version 3): the public paths, the health endpoints
/// and the metric names and labels. Every value is written out here, not read from SHIP's code, so a rename fails a test
/// instead of quietly breaking a home portal, a monitor or a dashboard. Changes are additive; a rename keeps the old name
/// for one release.
/// </summary>
public partial class IntegrationContractTests : IDisposable
{
    private const string Token = "contract-token-0123456789abcdef";

    private static readonly string[] SignInMethods = ["password", "entra", "authenticator"];
    private static readonly string[] Outcomes = ["success", "next_step", "refused", "throttled", "error"];
    private static readonly string[] RecoveryMethods = ["email_code", "push_code", "questions", "authenticator"];
    private static readonly string[] ResetOutcomes = ["success", "refused", "throttled", "error"];

    private static readonly string[] DocumentedNames =
    [
        "`/forgot`", "`/forgot-username`", "`/password`", "`/register`", "`/me`", "`/signin`", "`/healthz`", "`/healthz/ready`",
        "`ship_broker_connected`", "`ship_active_sessions`", "`ship_sign_ins_total`", "`ship_recoveries_total`", "`ship_recovery_resets_total`",
        "`/.well-known/dock-app.json`", "`/connect/dock`", "Dock protocol 1, revision 1.5.0",
        "`/.well-known/openid-configuration`", "`/oidc/jwks`", "`/api/directory/v1/snapshot`", "`/api/directory/v1/changes`",
    ];

    private readonly TempDirectory _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Theory]
    [InlineData("/forgot")]
    [InlineData("/forgot-username")]
    [InlineData("/password")]
    [InlineData("/register")]
    [InlineData("/signin")]
    public async Task The_public_pages_answer_anyone(string path)
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task OpenID_Connect_discovery_says_what_the_provider_offers_and_where()
    {
        const string issuer = "https://ship.example.test";
        await using var portal = await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?> { ["OidcClients:Issuer"] = issuer },
            brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()),
            factory: new PortalFactory(("Ship:Hosting:PublicUrl", issuer)));
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });

        using var response = await client.GetAsync(new Uri("/.well-known/openid-configuration", UriKind.Relative), TestContext.Current.CancellationToken);
        var document = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        string[] Strings(string name) => [.. document[name]!.AsArray().Select(value => value!.GetValue<string>())];

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("*", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
        Assert.Equal("public, max-age=300", response.Headers.CacheControl?.ToString());
        Assert.Equal(issuer, document["issuer"]!.GetValue<string>());
        Assert.Equal(issuer + "/oidc/jwks", document["jwks_uri"]!.GetValue<string>());
        Assert.Equal(issuer + "/oidc/authorize", document["authorization_endpoint"]!.GetValue<string>());
        Assert.Equal(issuer + "/oidc/token", document["token_endpoint"]!.GetValue<string>());
        Assert.Equal(issuer + "/oidc/userinfo", document["userinfo_endpoint"]!.GetValue<string>());
        Assert.Equal(issuer + "/oidc/logout", document["end_session_endpoint"]!.GetValue<string>());
        Assert.Equal(["code"], Strings("response_types_supported"));
        Assert.Equal(["query"], Strings("response_modes_supported"));
        Assert.True(document["authorization_response_iss_parameter_supported"]!.GetValue<bool>());
        Assert.Equal(["authorization_code", "client_credentials"], Strings("grant_types_supported"));
        Assert.Equal(["public"], Strings("subject_types_supported"));
        Assert.Equal(["RS256"], Strings("id_token_signing_alg_values_supported"));
        Assert.Equal(["S256"], Strings("code_challenge_methods_supported"));
        Assert.Equal(["client_secret_basic", "client_secret_post"], Strings("token_endpoint_auth_methods_supported"));
        Assert.Equal(["openid", "profile", "email", "groups", "ship.session.activity"], Strings("scopes_supported"));
        Assert.EndsWith(Ship.Portal.Oidc.SessionActivityEndpoints.Path, document["ship_session_activity_endpoint"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Equal(["mfa", "pwd"], Strings("acr_values_supported"));
        Assert.Subset(Strings("claims_supported").ToHashSet(), new HashSet<string> { "sub", "auth_time", "acr", "amr", "groups", "_ship_groups_truncated", "email_verified", "ship_roles" });
        Assert.True(document["backchannel_logout_supported"]!.GetValue<bool>());
        Assert.True(document["backchannel_logout_session_supported"]!.GetValue<bool>());
    }

    [Fact]
    public async Task The_profile_page_exists_behind_sign_in()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var anonymous = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        using var signedIn = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Redirect, anonymous.StatusCode);
        Assert.StartsWith("http://localhost/signin?returnUrl=%2Fme", anonymous.Headers.Location?.ToString(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
    }

    [Fact]
    public async Task Liveness_says_healthy_and_readiness_says_not_ready_without_a_broker()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var ct = TestContext.Current.CancellationToken;

        using var live = await client.GetAsync(new Uri("/healthz", UriKind.Relative), ct);
        using var ready = await client.GetAsync(new Uri("/healthz/ready", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        Assert.Equal("Healthy", await live.Content.ReadAsStringAsync(ct));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Equal("not ready: broker not connected", await ready.Content.ReadAsStringAsync(ct));
        Assert.Equal("text/plain", ready.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-store", ready.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task Readiness_says_ready_while_a_broker_is_connected_and_needs_no_sign_in()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var client = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        var ct = TestContext.Current.CancellationToken;

        // Monitors poll often: every answer is the same, with nothing counted against them.
        for (var i = 0; i < 30; i++)
        {
            using var ready = await client.GetAsync(new Uri("/healthz/ready", UriKind.Relative), ct);
            Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
            Assert.Equal("ready", await ready.Content.ReadAsStringAsync(ct));
        }
    }

    [Fact]
    public async Task The_metric_names_types_and_labels_stay_as_published()
    {
        var tokenFile = Path.Combine(_folder.Path, "token");
        await File.WriteAllTextAsync(tokenFile, Token, TestContext.Current.CancellationToken);
        using var factory = new PortalFactory(("Ship:Metrics:Enabled", "true"), ("Ship:Metrics:TokenFile", tokenFile));
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/metrics", UriKind.Relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        var text = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        AssertFamily(text, "ship_broker_connected", "gauge", [string.Empty]);
        AssertFamily(text, "ship_active_sessions", "gauge", [string.Empty]);
        AssertFamily(text, "ship_sign_ins_total", "counter",
            [.. SignInMethods.SelectMany(method => Outcomes.Select(outcome => $"method=\"{method}\",outcome=\"{outcome}\""))]);
        AssertFamily(text, "ship_recoveries_total", "counter",
            [.. RecoveryMethods.SelectMany(method => Outcomes.Select(outcome => $"method=\"{method}\",outcome=\"{outcome}\""))]);
        AssertFamily(text, "ship_recovery_resets_total", "counter", [.. ResetOutcomes.Select(outcome => $"outcome=\"{outcome}\"")]);
    }

    [Fact]
    public void The_contract_document_lists_everything_pinned_here()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        var contract = File.ReadAllText(Path.Combine(directory.FullName, "docs", "integration-contract.md"));

        Assert.Contains("Contract version 4", contract, StringComparison.Ordinal);
        foreach (var item in DocumentedNames)
        {
            Assert.Contains(item, contract, StringComparison.Ordinal);
        }

        // Each metric's row in the table gives its type and each label with exactly its values.
        AssertRow(contract, "ship_broker_connected", "gauge", []);
        AssertRow(contract, "ship_active_sessions", "gauge", []);
        AssertRow(contract, "ship_sign_ins_total", "counter", [("method", SignInMethods), ("outcome", Outcomes)]);
        AssertRow(contract, "ship_recoveries_total", "counter", [("method", RecoveryMethods), ("outcome", Outcomes)]);
        AssertRow(contract, "ship_recovery_resets_total", "counter", [("outcome", ResetOutcomes)]);
    }

    // A row reads "| `name` | type | `label`: `value`, `value`; `label`: ... |", or "none. ..." for no labels.
    private static void AssertRow(string contract, string metric, string type, (string Label, string[] Values)[] labels)
    {
        var row = Assert.Single(contract.Split('\n'), line => line.StartsWith($"| `{metric}` |", StringComparison.Ordinal));
        var cells = row.Split('|', StringSplitOptions.TrimEntries);
        Assert.Equal(type, cells[2]);
        if (labels.Length == 0)
        {
            Assert.StartsWith("none", cells[3], StringComparison.Ordinal);
            return;
        }

        var documented = cells[3].Split(';', StringSplitOptions.TrimEntries)
            .Select(part => part.Split(':', 2, StringSplitOptions.TrimEntries))
            .ToDictionary(
                pair => pair[0].Trim('`'),
                pair => pair[1].Split(',', StringSplitOptions.TrimEntries).Select(value => value.Trim('`')).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal(labels.Select(label => label.Label).Order(StringComparer.Ordinal), documented.Keys.Order(StringComparer.Ordinal));
        foreach (var (label, values) in labels)
        {
            Assert.Equal(values.Order(StringComparer.Ordinal), documented[label]);
        }
    }

    // The HELP and TYPE lines, and exactly these series (label sets) for the family: none missing, none added.
    private static void AssertFamily(string text, string name, string type, string[] labelSets)
    {
        Assert.Matches(new Regex($"(?m)^# HELP {Regex.Escape(name)} \\S.*$"), text);
        Assert.Contains($"\n# TYPE {name} {type}\n", "\n" + text, StringComparison.Ordinal);
        var series = SeriesLine().Matches(text)
            .Where(match => match.Groups["name"].Value == name)
            .Select(match => match.Groups["labels"].Value)
            .ToList();
        Assert.Equal(labelSets.Order(StringComparer.Ordinal), series.Order(StringComparer.Ordinal));
    }

    [GeneratedRegex(@"(?m)^(?<name>[a-z_]+)(?:\{(?<labels>[^}]*)\})? [0-9.eE+-]+$")]
    private static partial Regex SeriesLine();
}
