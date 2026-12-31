using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class RecoverySetupPortalTests
{
    private static Dictionary<string, string?> Policy(int skips = 1, bool require = true) => new()
    {
        ["Recovery:Enabled"] = "true",
        ["Recovery:EmailCode"] = "Off",
        ["Recovery:SecurityQuestions"] = "Required",
        ["Recovery:RequireSetup"] = require ? "true" : "false",
        ["Recovery:SetupSkips"] = skips.ToString(System.Globalization.CultureInfo.InvariantCulture),
        ["SecurityQuestions:Enabled"] = "true",
    };

    private static Task<PortalWithBroker> StartAsync(Dictionary<string, string?> policy) =>
        PortalWithBroker.StartAsync(policy: policy, brokerServices: services => services.AddSingleton<IBrokerMailer>(new FakeMailer()));

    private static Uri Path(string value) => new(value, UriKind.Relative);

    private static async Task<HttpResponseMessage> LoadAsync(HttpClient browser, string path)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Path(path));
        request.Headers.Accept.ParseAdd("text/html");
        return await browser.SendAsync(request, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Nothing_changes_for_a_policy_that_does_not_ask()
    {
        await using var portal = await StartAsync(Policy(require: false));
        using var browser = portal.CreateBrowser();

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);

        Assert.Equal("/", signIn.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Sign_in_stops_at_the_set_up_page_which_can_be_skipped_only_as_often_as_allowed()
    {
        await using var portal = await StartAsync(Policy(skips: 1));
        var ct = TestContext.Current.CancellationToken;
        using var browser = portal.CreateBrowser();

        using var first = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);
        Assert.Equal("/recovery-setup?returnUrl=%2F", first.Headers.Location?.OriginalString);
        var page = await browser.GetStringAsync(Path("/recovery-setup?returnUrl=%2F"), ct);
        Assert.Contains("Security questions", page, StringComparison.Ordinal);
        Assert.Contains("you can skip once more", page, StringComparison.Ordinal);

        using var skipped = await PostFormAsync(browser, page, "/auth/recovery-setup/skip", "/");
        Assert.Equal("/", skipped.Headers.Location?.OriginalString);

        using var other = portal.CreateBrowser();
        using var second = await PortalWithBroker.PostSignInAsync(other, "jordan.langley", FakeDirectory.Password);
        Assert.Equal("/recovery-setup?returnUrl=%2F", second.Headers.Location?.OriginalString);
        var held = await other.GetStringAsync(Path("/recovery-setup?returnUrl=%2F"), ct);
        Assert.DoesNotContain("/auth/recovery-setup/skip", held, StringComparison.Ordinal);

        // A forged skip past the limit changes nothing, and other pages lead back here.
        using var forced = await PostFormAsync(other, held, "/auth/recovery-setup/skip", "/");
        Assert.Equal("/recovery-setup?returnUrl=%2F", forced.Headers.Location?.OriginalString);
        using var home = await LoadAsync(other, "/");
        Assert.Equal(HttpStatusCode.Redirect, home.StatusCode);
        Assert.StartsWith("/recovery-setup", home.Headers.Location?.OriginalString, StringComparison.Ordinal);
        using var profile = await LoadAsync(other, "/me");
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
    }

    [Fact]
    public async Task A_held_session_can_still_sign_out_and_use_what_a_portal_loads()
    {
        await using var portal = await StartAsync(Policy(skips: 0));
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        using var home = await LoadAsync(browser, "/");
        Assert.StartsWith("/recovery-setup", home.Headers.Location?.OriginalString, StringComparison.Ordinal);

        foreach (var path in new[] { "/dock/surface/account-profile", "/connect/dock", "/in-own-window?page=%2Fme", "/help-popup?ship-popup=1", "/admin", "/oidc/logout" })
        {
            using var response = await LoadAsync(browser, path);
            Assert.False(response.Headers.Location?.OriginalString.Contains("/recovery-setup", StringComparison.Ordinal) ?? false, path);
        }
    }

    internal static async Task<HttpResponseMessage> PostFormAsync(HttpClient browser, string page, string action, string returnUrl)
    {
        const string Marker = "name=\"__RequestVerificationToken\" value=\"";
        var at = page.IndexOf(Marker, StringComparison.Ordinal) + Marker.Length;
        var token = page[at..page.IndexOf('"', at)];
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["returnUrl"] = returnUrl,
        });
        return await browser.PostAsync(Path(action), form, TestContext.Current.CancellationToken);
    }
}
