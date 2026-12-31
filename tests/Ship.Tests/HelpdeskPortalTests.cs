using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Portal.Components.Pages.Helpdesk;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class HelpdeskPortalTests
{
    private static readonly Dictionary<string, string?> Policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Helpdesk:Enabled"] = "true",
        ["Helpdesk:Groups:0"] = FakeDirectory.HelpdeskGroup,
        ["Helpdesk:ScopeOus:0"] = "OU=Staff,DC=example,DC=test",
        ["Helpdesk:ProfileFields:0"] = "title",
    };

    private static async Task<PortalWithBroker> StartAsync(IDictionary<string, string?>? policy = null, FakeLogCollector? logs = null)
    {
        var portal = await PortalWithBroker.StartAsync(policy: policy ?? Policy, brokerServices: services =>
        {
            services.AddSingleton<IBrokerMailer>(new FakeMailer());
            if (logs is not null)
            {
                services.CaptureBrokerLogs(logs);
            }
        });
        var kim = portal.Directory.Add("1500", "kim.helpdesk", "kim@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk], container: "OU=IT,DC=example,DC=test");
        portal.Directory.GroupMembers[FakeDirectory.HelpdeskGroup] = [kim.Sid];
        portal.Directory.AddHelpdeskTarget(FakeDirectory.Ann, "ann@personal.example");
        portal.Directory.AddHelpdeskTarget(FakeDirectory.JordanAsTarget, FakeDirectory.JordanRecoveryEmail, groups: [FakeDirectory.DomainUsers, FakeDirectory.AdminGroupSid]);
        return portal;
    }

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal, string username)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, username, FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task People_outside_the_helpdesk_are_refused_and_see_no_directory_data()
    {
        await using var portal = await StartAsync();
        using var browser = await SignInAsync(portal, "jordan.langley");
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri($"/helpdesk/users/{FakeDirectory.Ann.Summary.Id:D}", UriKind.Relative), ct);
        var page = await response.Content.ReadAsStringAsync(ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("Helpdesk only", page, StringComparison.Ordinal);
        Assert.Contains("<title>Helpdesk ", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/helpdesk\"", home, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.HelpdeskSearches);
    }

    [Fact]
    public async Task Outside_the_allowed_networks_the_helpdesk_says_so()
    {
        // The test server reports no client address, which counts as outside.
        await using var portal = await StartAsync(new Dictionary<string, string?>(Policy) { ["Admin:AllowedNetworks:0"] = "10.0.0.0/8" });
        using var browser = await SignInAsync(portal, "kim.helpdesk");
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri("/helpdesk?q=ann", UriKind.Relative), ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("The helpdesk is only available from your network.", await response.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/helpdesk\"", home, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.HelpdeskSearches);
    }
    [Fact]
    public async Task The_helpdesk_finds_people_in_scope_and_a_plain_GET_of_their_card_opens_nothing()
    {
        var logs = new FakeLogCollector();
        await using var portal = await StartAsync(logs: logs);
        using var browser = await SignInAsync(portal, "kim.helpdesk");
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var home = await GetAsync("/");
        var search = WebUtility.HtmlDecode(await GetAsync("/helpdesk?q=ann"));
        var ann = WebUtility.HtmlDecode(await GetAsync($"/helpdesk/users/{FakeDirectory.Ann.Summary.Id:D}"));

        Assert.Contains("href=\"/helpdesk\"", home, StringComparison.Ordinal);
        Assert.Contains($"href=\"/helpdesk/users/{FakeDirectory.Ann.Summary.Id:D}\"", search, StringComparison.Ordinal);
        Assert.DoesNotContain("Bob Locked", search, StringComparison.Ordinal);
        Assert.DoesNotContain("Engineer", ann, StringComparison.Ordinal);
        Assert.DoesNotContain("Check it's them", ann, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.GetSnapshot(), log => log.Id.Id == 7572);
    }

    [Fact]
    public async Task An_opened_card_shows_who_it_is_and_ways_to_check_them_and_is_logged()
    {
        var logs = new FakeLogCollector();
        await using var portal = await StartAsync(logs: logs);
        Task<string> OpenAsync(Guid id) => InteractiveHtml.RenderAsync<HelpdeskUser>(
            portal, "kim.helpdesk", $"/helpdesk/users/{id:D}", new() { [nameof(HelpdeskUser.Id)] = id });

        var ann = await OpenAsync(FakeDirectory.Ann.Summary.Id);
        var jordan = await OpenAsync(FakeDirectory.JordanAsTarget.Summary.Id);

        Assert.Contains("Engineer", ann, StringComparison.Ordinal);
        Assert.DoesNotContain("Test account", ann, StringComparison.Ordinal);
        Assert.Contains("Check it's them", ann, StringComparison.Ordinal);
        Assert.Contains("Send a code", ann, StringComparison.Ordinal);
        Assert.Contains("Check it's them first with a code by email", ann, StringComparison.Ordinal);
        Assert.DoesNotContain("ann@personal.example", ann, StringComparison.Ordinal);
        Assert.Contains("The helpdesk can't change this account", jordan, StringComparison.Ordinal);
        Assert.DoesNotContain("Send a code", jordan, StringComparison.Ordinal);
        Assert.Equal(2, logs.GetSnapshot().Count(log => log.Id.Id == 7572));
    }

    [Fact]
    public void Only_ways_of_checking_the_caller_that_can_be_used_for_them_are_offered()
    {
        HelpdeskVerificationMethod[] email = [HelpdeskVerificationMethod.EmailCode];
        HelpdeskVerificationMethod[] questions = [HelpdeskVerificationMethod.SecurityQuestions];
        var reset = new HelpdeskActionState(HelpdeskAction.ResetPassword, true, [.. email, .. questions], false, false);
        var unlock = new HelpdeskActionState(HelpdeskAction.Unlock, true, questions, false, false);
        var card = FakeCard(
            [new(HelpdeskVerificationMethod.EmailCode, true, "a***@personal.example"), new(HelpdeskVerificationMethod.SecurityQuestions, false, "Hasn't set them up."),
             new(HelpdeskVerificationMethod.Authenticator, true, null)],
            [reset, unlock]);

        // The authenticator is there, but nothing offered accepts it; the questions are accepted, but not set up.
        Assert.Equal(email, Ship.Portal.Components.Pages.Helpdesk.HelpdeskUser.UsableMethods(card));
        Assert.Equal("Check it's them first with a code by email.", Ship.Portal.Components.Helpdesk.VerificationHint.Describe(reset, null, email));
        Assert.Contains("Escalate to a directory administrator", Ship.Portal.Components.Helpdesk.VerificationHint.Describe(reset, unlock, email), StringComparison.Ordinal);
        Assert.Equal("Check it's them first with a code by email or their security questions; unlocking too needs their security questions.",
            Ship.Portal.Components.Helpdesk.VerificationHint.Describe(reset, unlock, null));
        Assert.Null(Ship.Portal.Components.Pages.Helpdesk.HelpdeskUser.SharedHint([reset, unlock]));
        Assert.Same(reset, Ship.Portal.Components.Pages.Helpdesk.HelpdeskUser.SharedHint([reset, reset with { Action = HelpdeskAction.ClearQuestions }]));
    }

    [Fact]
    public async Task Moving_focus_to_a_control_that_went_away_never_breaks_the_page()
    {
        // After a check passes the page focuses the next control; if the form it was in has closed, nothing happens.
        await Ship.Portal.Components.Pages.Helpdesk.HelpdeskUser.FocusAsync(() => ValueTask.FromException(new Microsoft.JSInterop.JSException("The element is gone.")));
        await Ship.Portal.Components.Pages.Helpdesk.HelpdeskUser.FocusAsync(() => ValueTask.FromException(new InvalidOperationException("Not rendered.")));
    }
    private static HelpdeskUserCard FakeCard(IReadOnlyList<HelpdeskMethodState> methods, IReadOnlyList<HelpdeskActionState> actions) =>
        new(new HelpdeskUserSummary(Guid.NewGuid(), "Ann Example", "ann.example", null, "example.test/Staff", true, LockedOut: true), [], null, null, false, false, null,
            SecurityQuestionsSet: true, AuthenticatorSet: true, RecoveryEmailSet: true, null, methods, [], actions, new HelpdeskResetOptions(true, "a***@personal.example", TimeSpan.FromHours(1), true, true, false));
    [Fact]
    public async Task The_set_password_page_opens_without_signing_in_and_keeps_the_link_out_of_the_request()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri("/set-password", UriKind.Relative), TestContext.Current.CancellationToken);
        var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Opening your link", page, StringComparison.Ordinal);
    }
}
