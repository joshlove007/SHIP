using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.Alerts;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Settings;

namespace Ship.Tests.Broker;

public sealed class AdminAlertsTests : IDisposable
{
    private const string DomainAdmins = FakeDirectory.DomainSid + "-512";

    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakeWebhook _webhook = new();
    private readonly InMemoryReminderStateStore _state = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private sealed class FakeWebhook : HttpMessageHandler
    {
        public List<(string Body, string Timestamp, string Signature)> Received { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Received.Add((await request.Content!.ReadAsStringAsync(cancellationToken),
                request.Headers.GetValues("X-Ship-Timestamp").Single(), request.Headers.GetValues("X-Ship-Signature").Single()));
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    public void Dispose() => _webhook.Dispose();

    private AdminAlerts Alerts()
    {
        IServiceProvider? provider = null;
        _directory.GroupSids["Domain Admins"] = DomainAdmins;
        _directory.GroupSids[FakeDirectory.AdminGroup] = FakeDirectory.AdminGroupSid;
        _directory.AlertGroups[DomainAdmins] = [new GroupMember("S-1-5-21-100-200-300-500", "administrator")];
        _directory.AlertGroups[FakeDirectory.AdminGroupSid] = [new GroupMember(FakeDirectory.Jordan.Sid, FakeDirectory.Jordan.SamAccountName)];
        var secret = new FakeMailPasswordStore();
        secret.Save("a-long-test-signing-secret", "test");
        TestBroker.Create(_directory, _time, policy: _policy, services: services =>
        {
            services.AddSingleton<IBrokerMailer>(_mailer);
            services.AddSingleton(new PushHttp(_webhook));
            services.AddSingleton(new AlertWebhookSecret(secret));
            services.AddSingleton(new AlertStateStore(_state));
        }, built: built => provider = built);
        return provider!.GetRequiredService<AdminAlerts>();
    }

    [Fact]
    public async Task A_new_domain_admin_is_emailed_to_the_admins_and_sent_to_the_signed_webhook()
    {
        _policy["AdminAlerts:WebhookUrl"] = "https://hooks.example.test/ship";
        var alerts = Alerts();
        var cancellationToken = TestContext.Current.CancellationToken;

        await alerts.CheckAsync(cancellationToken);
        var quietAtFirst = _mailer.Sent.Count + _webhook.Received.Count;
        _directory.AlertGroups[DomainAdmins].Add(new GroupMember("S-1-5-21-100-200-300-2001", "ann.example"));
        await alerts.CheckAsync(cancellationToken);
        await alerts.CheckAsync(cancellationToken);

        Assert.Equal(0, quietAtFirst);
        var mail = Assert.Single(_mailer.Sent);
        Assert.Contains("Domain Admins: added ann.example.", mail.TextBody, StringComparison.Ordinal);
        var (body, timestamp, signature) = Assert.Single(_webhook.Received);
        Assert.Equal(AlertWebhook.Sign("a-long-test-signing-secret", long.Parse(timestamp, System.Globalization.CultureInfo.InvariantCulture), body), signature);
        Assert.Contains("groupChange", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_member_without_a_username_is_named_and_an_admin_removed_by_the_change_still_hears_of_it()
    {
        var alerts = Alerts();
        var cancellationToken = TestContext.Current.CancellationToken;
        await alerts.CheckAsync(cancellationToken);

        _directory.AlertGroups[DomainAdmins].Add(new GroupMember("dn:CN=Vendor,DC=example,DC=test", "CN=Vendor,DC=example,DC=test"));
        _directory.AlertGroups[FakeDirectory.AdminGroupSid].Clear();
        await alerts.CheckAsync(cancellationToken);

        var mail = Assert.Single(_mailer.Sent);
        Assert.Contains("added CN=Vendor", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains("Removed jordan.langley", mail.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_group_that_cannot_be_read_does_not_stop_the_others_and_a_vanished_one_is_told_of()
    {
        var alerts = Alerts();
        var cancellationToken = TestContext.Current.CancellationToken;
        await alerts.CheckAsync(cancellationToken);

        _directory.AlertGroupThrows.Add(DomainAdmins);
        _directory.AlertGroups[FakeDirectory.AdminGroupSid].Add(new GroupMember("S-1-5-21-100-200-300-2001", "ann.example"));
        await alerts.CheckAsync(cancellationToken);
        _directory.AlertGroupThrows.Clear();
        _directory.AlertGroups.Remove(DomainAdmins);
        await alerts.CheckAsync(cancellationToken);

        Assert.Collection(_mailer.Sent.Where(mail => mail.To == _mailer.Sent.First().To),
            mail => Assert.Contains("added ann.example", mail.TextBody, StringComparison.Ordinal),
            mail => Assert.Contains("can no longer be found", mail.TextBody, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Turning_alerts_off_is_told_the_way_they_went_before()
    {
        _policy["AdminAlerts:WebhookUrl"] = "https://hooks.example.test/ship";
        var alerts = Alerts();
        var cancellationToken = TestContext.Current.CancellationToken;
        await alerts.CheckAsync(cancellationToken);

        _policy.Remove("AdminAlerts:WebhookUrl");
        _policy["AdminAlerts:Email"] = "false";
        await Alerts().CheckAsync(cancellationToken);

        Assert.Contains("alertsChanged", Assert.Single(_webhook.Received).Body, StringComparison.Ordinal);
        Assert.Contains("email", Assert.Single(_mailer.Sent).TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Storms_and_abuse_are_quiet_until_turned_on()
    {
        var alerts = Alerts();

        await alerts.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Empty(_mailer.Sent);
        Assert.Empty(_webhook.Received);
    }
}
