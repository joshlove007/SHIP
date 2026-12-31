using System.Net;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Channel;
using Ship.Core.Passwords;
using Ship.Portal.Broker;
using Ship.Portal.Components.Admin;
using Ship.Portal.Components.Pages.Admin;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class PasswordPolicyPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static async Task<string> GetAsync(HttpClient browser, string path) =>
        WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken));

    [Fact]
    public async Task Admins_get_the_password_policies_page_and_a_policys_page_with_who_it_applies_to()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        var list = await GetAsync(browser, "/admin/password-policies");
        var admins = await GetAsync(browser, $"/admin/password-policies/{FakeDirectory.AdminsPasswordPolicyId:D}");
        var users = await GetAsync(browser, "/admin/users");

        Assert.Contains("Domain password policy", list, StringComparison.Ordinal);
        Assert.Contains("7 characters", list, StringComparison.Ordinal);
        Assert.Contains("Enforced by Active Directory, not just by SHIP.", list, StringComparison.Ordinal);
        Assert.Contains("href=\"/settings/PasswordRules\"", list, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/password-policies/{FakeDirectory.AdminsPasswordPolicyId:D}\"", list, StringComparison.Ordinal);
        Assert.Contains("New policy", list, StringComparison.Ordinal);
        Assert.Contains("16 characters", admins, StringComparison.Ordinal);
        Assert.Contains("Until an admin unlocks it", admins, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.DomainAdminsGroupId:D}\"", admins, StringComparison.Ordinal);
        Assert.Contains("Add users or groups", admins, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/password-policies\"", users, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_users_page_links_the_policy_that_applies_to_them()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);

        var dana = await GetAsync(browser, $"/admin/users/{FakeDirectory.ProtectedDana.Summary.Id:D}");
        var ann = await GetAsync(browser, $"/admin/users/{FakeDirectory.Ann.Summary.Id:D}");

        Assert.Contains($"<a href=\"/admin/password-policies/{FakeDirectory.AdminsPasswordPolicyId:D}\">Admins</a>", dana, StringComparison.Ordinal);
        Assert.Contains("Default domain policy", ann, StringComparison.Ordinal);
    }

    [Fact]
    public void Reviewing_an_edit_leaves_a_description_kept_from_elsewhere_alone_but_checks_a_changed_one()
    {
        var settings = new PasswordSettings(14, true, false, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(60), 5, null, TimeSpan.FromMinutes(30));
        // Written in ADAC, on two lines.
        var opened = new PasswordSettingsValues(10, "Admins\nand service accounts", settings);

        var settingsOnly = PasswordSettingsUi.ReviewProblems(opened, null, new PasswordSettingsDraft(opened) { MinimumLength = 20 }.ToValues());
        var newDescription = PasswordSettingsUi.ReviewProblems(opened, null, opened with { Description = "Admins\nonly" });
        var newPolicy = PasswordSettingsUi.ReviewProblems(null, "Admins", opened);

        Assert.Empty(settingsOnly);
        Assert.Equal([PasswordSettingsRules.Description], newDescription.Select(problem => problem.Key));
        Assert.Equal([PasswordSettingsRules.Description], newPolicy.Select(problem => problem.Key));
    }

    [Fact]
    public async Task Applying_a_policy_to_more_than_the_broker_takes_at_once_goes_in_batches_and_stops_at_the_first_refusal()
    {
        var picked = Enumerable.Range(1, 120).Select(_ => Guid.NewGuid()).ToList();
        var policy = new PasswordSettingsDetails(new PasswordSettingsSummary(Guid.NewGuid(), "Staff", null, 20, null, 0, false), "CN=Staff", null, null, [], false, null, true);
        var sent = new List<int>();
        Task<BrokerResult<PasswordSettingsDetails>> Send(IReadOnlyList<Guid> batch, bool refuseSecond)
        {
            sent.Add(batch.Count);
            return Task.FromResult(refuseSecond && sent.Count == 2
                ? new BrokerResult<PasswordSettingsDetails>(null, PasswordPolicyErrorCodes.NotApplicable, "Not a user or a global security group.")
                : new BrokerResult<PasswordSettingsDetails>(policy, null, null));
        }

        var all = await PasswordPolicyDetail.InBatchesAsync(picked, batch => Send(batch, false));
        var allSent = sent.ToList();
        sent.Clear();
        var stopped = await PasswordPolicyDetail.InBatchesAsync(picked, batch => Send(batch, true));

        Assert.Equal([50, 50, 20], allSent);
        Assert.Equal((120, true), (all.Done, all.Failed is null && all.Last is not null));
        Assert.Equal([50, 50], sent);
        Assert.Equal((50, PasswordPolicyErrorCodes.NotApplicable), (stopped.Done, stopped.Failed?.ErrorCode));
        Assert.NotNull(stopped.Last);
    }

    [Fact]
    public async Task Changing_your_password_shows_the_rules_of_your_own_policy()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.Object(FakeDirectory.JordanAsTarget.Summary.Id).Values[PasswordSettingsText.Resultant] = ["CN=Admins," + FakeDirectory.PasswordSettingsContainerDn];
        using var anonymous = portal.CreateBrowser();
        using var browser = await SignInAsync(portal);

        var signedOut = await GetAsync(anonymous, "/password");
        var signedIn = await GetAsync(browser, "/password");

        Assert.Contains("At least 10 characters", signedOut, StringComparison.Ordinal);
        Assert.Contains("At least 16 characters", signedIn, StringComparison.Ordinal);
        Assert.Contains("Your account has its own password rules", signedIn, StringComparison.Ordinal);
        Assert.DoesNotContain("Admins", signedIn, StringComparison.Ordinal);
    }
}
