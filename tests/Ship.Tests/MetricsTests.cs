using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Channel;
using Ship.Portal.BotCheck;
using Ship.Portal.Hosting;
using Ship.Portal.Metrics;

namespace Ship.Tests.Hosting;

public partial class MetricsTests : IDisposable
{
    private const string Token = "metrics-token-0123456789abcdef";

    private readonly TempDirectory _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    private string TokenFile(string token = Token)
    {
        var path = Path.Combine(_folder.Path, "ship_metrics_token");
        File.WriteAllText(path, token + "\n");
        return path;
    }

    private MetricsAccess Access(string? tokenFile = null, params string[] networks)
    {
        var options = new MetricsOptions { Enabled = true, TokenFile = tokenFile };
        foreach (var network in networks)
        {
            options.AllowedNetworks.Add(network);
        }

        return MetricsAccess.Create(options, NullLogger.Instance, defaultTokenFile: Path.Combine(_folder.Path, "no-such-secret"));
    }

    private static DefaultHttpContext Request(string? authorization = null, string? peer = null, bool forwarded = false)
    {
        var context = new DefaultHttpContext();
        if (authorization is not null)
        {
            context.Request.Headers.Authorization = authorization;
        }

        if (peer is not null)
        {
            context.Features.Set(new ImmediatePeer(IPAddress.Parse(peer), forwarded));
        }

        return context;
    }

    [Fact]
    public void A_token_must_be_sent_exactly()
    {
        var access = Access(TokenFile());

        Assert.True(access.IsOn);
        Assert.Equal(MetricsDecision.Allowed, access.Check(Request("Bearer " + Token)));
        Assert.Equal(MetricsDecision.Unauthorized, access.Check(Request()));
        Assert.Equal(MetricsDecision.Unauthorized, access.Check(Request("Bearer " + Token[..^1])));
        Assert.Equal(MetricsDecision.Unauthorized, access.Check(Request("Basic " + Token)));
    }

    [Fact]
    public void Networks_only_count_for_requests_straight_from_them_never_through_a_proxy()
    {
        var access = Access(null, "10.0.0.0/8", "fd00::/8");

        Assert.Equal(MetricsDecision.Allowed, access.Check(Request(peer: "10.1.2.3")));
        Assert.Equal(MetricsDecision.Allowed, access.Check(Request(peer: "::ffff:10.1.2.3")));
        Assert.Equal(MetricsDecision.Forbidden, access.Check(Request(peer: "10.1.2.3", forwarded: true)));
        Assert.Equal(MetricsDecision.Forbidden, access.Check(Request(peer: "192.168.1.10")));
        Assert.Equal(MetricsDecision.Forbidden, access.Check(Request()));
    }

    [Theory]
    [InlineData("X-Forwarded-Prefix", "/ship")]
    [InlineData("X-Forwarded-Server", "proxy.example.test")]
    [InlineData("X-Original-For", "203.0.113.7:51234")]
    [InlineData("CF-Connecting-IP", "203.0.113.7")]
    public void Any_header_a_proxy_adds_means_the_request_was_passed_on(string header, string value)
    {
        var access = Access(null, "10.0.0.0/8");
        var request = Request(peer: "10.1.2.3");
        request.Request.Headers[header] = value;

        Assert.Equal(MetricsDecision.Forbidden, access.Check(request));
    }

    [Fact]
    public void With_a_token_and_networks_both_are_needed()
    {
        var access = Access(TokenFile(), "10.0.0.0/8");

        Assert.Equal(MetricsDecision.Allowed, access.Check(Request("Bearer " + Token, "10.1.2.3")));
        Assert.Equal(MetricsDecision.Forbidden, access.Check(Request("Bearer " + Token, "192.168.1.10")));
        Assert.Equal(MetricsDecision.Unauthorized, access.Check(Request(peer: "10.1.2.3")));
    }

    [Fact]
    public void Metrics_stay_off_unless_they_are_protected_by_something_usable()
    {
        Assert.False(MetricsAccess.Create(new MetricsOptions { TokenFile = TokenFile() }, NullLogger.Instance).IsOn);
        Assert.False(Access().IsOn);
        Assert.False(Access(TokenFile("short")).IsOn);
        Assert.False(Access(TokenFile("has spaces in the middle of it")).IsOn);
        Assert.False(Access(Path.Combine(_folder.Path, "missing")).IsOn);
        Assert.False(Access(null, "10.0.0.010/8").IsOn);
        Assert.Equal(MetricsDecision.Forbidden, Access().Check(Request("Bearer " + Token, "10.1.2.3")));
    }

    [Fact]
    public async Task The_endpoint_does_not_exist_by_default()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/metrics", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.DoesNotContain("ship_", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_endpoint_answers_prometheus_only_with_the_token()
    {
        using var factory = new PortalFactory(("Ship:Metrics:Enabled", "true"), ("Ship:Metrics:TokenFile", TokenFile()));
        using var client = factory.CreateClient();

        using var refused = await client.GetAsync(new Uri("/metrics", UriKind.Relative), TestContext.Current.CancellationToken);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/metrics", UriKind.Relative));
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", Token);
        using var allowed = await client.SendAsync(request, TestContext.Current.CancellationToken);
        var text = await allowed.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.DoesNotContain("ship_", await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        Assert.Equal("text/plain", allowed.Content.Headers.ContentType?.MediaType);
        Assert.Contains("\nship_broker_connected 0\n", text, StringComparison.Ordinal);
        Assert.Contains("\nship_broker_counters_available 0\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_sign_ins_total{method=\"password\",outcome=\"success\"} 0\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Answers_are_counted_by_method_and_outcome()
    {
        var metrics = new PortalMetrics();
        var account = new AccountSummary("S-1-5-21-1-2-3-1104", "jane", "jane@example.test", "Jane");
        var challenge = JsonSerializer.SerializeToElement(new { ticket = "", account, secondFactor = new { challenge = "abc" } }, ChannelProtocol.JsonOptions);

        metrics.BrokerCall(BrokerOperations.SignInWithPassword, null, BrokerResponse.Ok(Guid.NewGuid(), new SignInResult("ticket", DateTimeOffset.UnixEpoch, account)), TimeSpan.FromMilliseconds(20));
        metrics.BrokerCall(BrokerOperations.SignInWithPassword, null, new BrokerResponse(Guid.NewGuid(), true, challenge), TimeSpan.FromMilliseconds(20));
        metrics.BrokerCall(BrokerOperations.SignInWithPassword, null, BrokerResponse.Fail(Guid.NewGuid(), BrokerErrorCodes.InvalidCredentials, "no"), TimeSpan.FromMilliseconds(2));
        metrics.BrokerCall(BrokerOperations.SignInWithPassword, null, BrokerResponse.Fail(Guid.NewGuid(), BrokerErrorCodes.Throttled, "no"), TimeSpan.FromMilliseconds(2));
        metrics.BrokerCall(BrokerOperations.SignInWithPassword, null, null, TimeSpan.FromSeconds(30));
        metrics.BrokerCall(RecoveryOperations.Verify, new RecoveryVerifyRequest("jane", "123456", "portal-session-0123456789", RecoveryCodeVia.Push),
            BrokerResponse.Ok(Guid.NewGuid(), new RecoveryVerifyResult("reset-token", DateTimeOffset.UnixEpoch, "jane", "Jane")), TimeSpan.FromSeconds(2));
        metrics.BrokerCall(RecoveryOperations.Answer, null,
            BrokerResponse.Ok(Guid.NewGuid(), new RecoveryVerifyResult(null, DateTimeOffset.UnixEpoch, "jane", "Jane", CodeNeeded: true)), TimeSpan.FromSeconds(2));
        metrics.BotCheck(BotCheckPurpose.Registration, solved: false);

        var text = metrics.Render(brokerConnected: true, activeSessions: 3, broker: new BrokerCounters(5, 1, 2, 0, 40, 7));

        Assert.Contains("ship_sign_ins_total{method=\"password\",outcome=\"success\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_sign_ins_total{method=\"password\",outcome=\"next_step\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_sign_ins_total{method=\"password\",outcome=\"refused\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_sign_ins_total{method=\"password\",outcome=\"throttled\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_sign_ins_total{method=\"password\",outcome=\"error\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_recoveries_total{method=\"push_code\",outcome=\"success\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_recoveries_total{method=\"questions\",outcome=\"next_step\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_bot_checks_total{form=\"registration\",result=\"refused\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_broker_request_duration_seconds_bucket{le=\"0.025\"} 4\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_broker_request_duration_seconds_count 6\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_broker_requests_unanswered_total 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_active_sessions 3\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_mail_sends_total{outcome=\"failure\"} 1\n", text, StringComparison.Ordinal);
        Assert.Contains("ship_audit_events_dropped_total 7\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Labels_only_ever_take_fixed_values_whatever_requests_say()
    {
        var metrics = new PortalMetrics();
        var counters = new BrokerCounters(1, 1, 1, 1, 1, 1);
        var before = Series(metrics.Render(true, 0, counters));
        string[] operations =
        [
            BrokerOperations.SignInWithPassword, EntraOperations.SignIn, AuthenticatorOperations.SignInVerify, AuthenticatorOperations.SignInSetup,
            RecoveryOperations.Verify, RecoveryOperations.Answer, RecoveryOperations.Authenticator, RecoveryOperations.Reset,
            RegistrationOperations.Register, "admin.users.unlock", "made.up.operation-" + Guid.NewGuid(),
        ];
        for (var i = 0; i < 2000; i++)
        {
            var user = $"user{i}@example.test";
            var response = (i % 4) switch
            {
                0 => BrokerResponse.Fail(Guid.NewGuid(), $"code_{i}_{user}", user),
                1 => BrokerResponse.Ok(Guid.NewGuid(), new { user, ip = $"203.0.113.{i % 255}", resetToken = (string?)null }),
                2 => null,
                _ => BrokerResponse.Fail(Guid.NewGuid(), BrokerErrorCodes.Busy, "busy"),
            };
            metrics.BrokerCall(operations[i % operations.Length], new RecoveryVerifyRequest(user, "1", "portal-session-0123456789", $"via-{i}"), response, TimeSpan.FromMilliseconds(i));
            metrics.BotCheck((BotCheckPurpose)(i % 6), i % 2 == 0);
        }

        var text = metrics.Render(true, 12, counters);
        var after = Series(text);

        Assert.Equal(before.Select(series => series.Name + series.Labels), after.Select(series => series.Name + series.Labels));
        Assert.DoesNotContain("example.test", text, StringComparison.Ordinal);
        Assert.DoesNotContain("203.0.113", text, StringComparison.Ordinal);
        string[] known = [.. PortalMetrics.SignInMethods, .. PortalMetrics.RecoveryMethods, .. PortalMetrics.Outcomes, .. PortalMetrics.BotCheckResults,
            "sign_in", "registration", "recovery", "failure", "+Inf", .. PortalMetrics.LatencyBuckets.Select(bucket => bucket.ToString("R", System.Globalization.CultureInfo.InvariantCulture))];
        Assert.All(after.SelectMany(series => LabelValue().Matches(series.Labels).Select(match => match.Groups[1].Value)), value => Assert.Contains(value, known));
    }

    private static List<(string Name, string Labels)> Series(string text) =>
        [.. text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(line => !line.StartsWith('#'))
            .Select(line => SeriesLine().Match(line)).Select(match => (match.Groups["name"].Value, match.Groups["labels"].Value))];

    [GeneratedRegex(@"^(?<name>[a-z_]+)(?<labels>\{[^}]*\})? -?[0-9.E+-]+$")]
    private static partial Regex SeriesLine();

    [GeneratedRegex("=\"([^\"]*)\"")]
    private static partial Regex LabelValue();
}
