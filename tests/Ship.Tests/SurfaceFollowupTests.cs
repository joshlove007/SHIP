using System.Net;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Auth;
using Ship.Portal.BotCheck;
using Ship.Portal.Broker;
using Ship.Portal.Components.Pages;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class SurfaceFollowupTests
{
    private const string Host = "https://homepage.example.com";
    private const string Security = "/dock/surface/account-security";
    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    private static string Policy(bool account) => $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [
            { "Origin": "{{Host}}", "Capabilities": [ "surfaces" ], "Surfaces": [ "account.security" ], "AccountPages": {{(account ? "true" : "false")}} } ] } }
        """;

    private static async Task<HttpResponseMessage> FramedAsync(HttpClient client, string path, bool hint = true, string? cookie = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Dest", "iframe");
        if (hint)
        {
            request.Headers.Add("Sec-Fetch-Site", "same-origin");
            request.Headers.Add("Cookie", $"{FrameAncestors.HostHintCookie}={Uri.EscapeDataString(Host)}{(cookie is null ? string.Empty : $"; {cookie}")}");
        }

        return await client.SendAsync(request, Ct);
    }

    [Theory]
    [InlineData("questions", QuestionsErrorCodes.ReauthenticationRequired)]
    [InlineData("authenticator", AuthenticatorErrorCodes.ReauthenticationRequired)]
    [InlineData("push", PushChannelErrorCodes.ReauthenticationRequired)]
    public async Task Reauthentication_returns_to_the_card_on_the_surface_and_keeps_the_popup_for_a_host_without_account_pages(string card, string error)
    {
        var target = DockRoutes.SecurityReturnTarget(DockProtocol.SurfaceNames.AccountSecurity, card);
        var signIn = DockRoutes.ReauthenticationUrl(error, target);
        Assert.Equal($"{Security}#{card}", target);
        Assert.Equal($"/signin?error={error}&returnUrl={Uri.EscapeDataString(target)}", signIn);
        Assert.Equal($"/me#{card}", DockRoutes.SecurityReturnTarget(null, card));
        Assert.Equal($"/me#{card}", DockRoutes.SecurityReturnTarget(DockProtocol.SurfaceNames.AccountProfile, card));
        Assert.Equal(DockProtocol.SurfaceNames.AccountSecurity, DockRoutes.SurfaceOfReturnUrl(target));
        Assert.Null(DockRoutes.SurfaceOfReturnUrl($"//evil.example{Security}"));
        Assert.Null(DockRoutes.SurfaceOfReturnUrl($"/x/..{Security}"));

        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(Policy(account: false)));
        using var browser = portal.CreateBrowser();
        using var denied = await FramedAsync(browser, signIn);
        var launcher = denied.Headers.Location!.OriginalString;
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        Assert.StartsWith(DockRoutes.LauncherPath, launcher, StringComparison.Ordinal);
        using var page = await FramedAsync(browser, launcher);
        var html = WebUtility.HtmlDecode(await page.Content.ReadAsStringAsync(Ct));
        Assert.Contains($"data-ship-surface=\"{DockProtocol.SurfaceNames.AccountSecurity}\"", html, StringComparison.Ordinal);
        Assert.Contains("data-ship-surface-signin=\"1\"", html, StringComparison.Ordinal);
        Assert.Contains($"data-ship-popup=\"{target}\"", html, StringComparison.Ordinal);
        Assert.Contains($"href=\"/signin?error={error}&returnUrl={Uri.EscapeDataString(DockRoutes.PopupDonePath)}&ship-popup=1\"", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/signin?error=invalid_session")]
    [InlineData("/signin?error=invalid_session&returnUrl=")]
    public async Task A_framed_sign_in_launcher_with_no_return_target_still_renders(string path)
    {
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(Policy(account: false)));
        using var browser = portal.CreateBrowser();
        using var denied = await FramedAsync(browser, path);
        var launcher = denied.Headers.Location!.OriginalString;
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        Assert.StartsWith(DockRoutes.LauncherPath, launcher, StringComparison.Ordinal);

        using var page = await FramedAsync(browser, launcher);
        var html = WebUtility.HtmlDecode(await page.Content.ReadAsStringAsync(Ct));
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.DoesNotContain("data-ship-surface=", html, StringComparison.Ordinal);
        Assert.Contains("data-ship-popup=\"/\"", html, StringComparison.Ordinal);
        Assert.Contains($"href=\"/signin?error=invalid_session&returnUrl={Uri.EscapeDataString(DockRoutes.PopupDonePath)}&ship-popup=1\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Framed_sign_in_and_its_steps_report_the_surface_but_an_ordinary_sign_in_does_not()
    {
        var target = $"{Security}#questions";
        var query = $"?returnUrl={Uri.EscapeDataString(target)}";
        await using var portal = await PortalWithBroker.StartAsync(policyFile: new InMemoryPolicyFile(Policy(account: true)));
        using var browser = portal.CreateBrowser();
        using var signed = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);
        var cookie = string.Join("; ", signed.Headers.GetValues("Set-Cookie").Select(value => value.Split(';')[0]));

        foreach (var path in new[] { "/signin", "/signin/code", "/signin/setup", "/signin/recovery-codes" })
        {
            using var response = await FramedAsync(browser, path + query, cookie: cookie);
            var html = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Ct));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Contains($"data-ship-surface=\"{DockProtocol.SurfaceNames.AccountSecurity}\"", html, StringComparison.Ordinal);
            Assert.Contains("data-ship-surface-signin=\"1\"", html, StringComparison.Ordinal);
            Assert.Contains("data-ship-surface-content", html, StringComparison.Ordinal);
            if (path is "/signin/code" or "/signin/setup")
            {
                Assert.Contains($"/signin{query}", html, StringComparison.Ordinal);
            }
        }

        using var ordinary = await FramedAsync(browser, "/signin?returnUrl=%2Fme%23questions", cookie: cookie);
        Assert.DoesNotContain("data-ship-surface=", await ordinary.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        using var top = await browser.GetAsync(new Uri("/signin" + query, UriKind.Relative), Ct);
        Assert.DoesNotContain("data-ship-surface=", await top.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Equal("/signin/code?error=wrong", SecondFactorSignIn.PageWithError(false, "wrong", "/me"));
        Assert.Equal($"/signin/code?error=wrong&returnUrl={Uri.EscapeDataString(target)}", SecondFactorSignIn.PageWithError(false, "wrong", target));
        Assert.Equal($"/signin/setup?returnUrl={Uri.EscapeDataString(target)}", DockRoutes.WithSurfaceReturn("/signin/setup", target));
    }

    [Fact]
    public async Task A_successful_in_place_password_change_notifies_once_and_the_profile_can_reload_its_password_card()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        portal.Directory.ProfileMustChange = true;
        using var scope = portal.Factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var user = await DockPortalTests.SignedInUserAsync(portal, scope);
        var profile = new MyProfile();
        Set(profile, "Broker", services.GetRequiredService<BrokerClient>());
        Set(profile, "_user", user);
        await (Task)Invoke(profile, "LoadProfileAsync")!;
        Assert.True(profile.Profile!.PasswordMustChange);

        var password = new ChangePassword { Policy = FakeDirectory.Policy };
        var notified = 0;
        Set(password, "OnChanged", EventCallback.Factory.Create(this, async () =>
        {
            notified++;
            portal.Directory.ProfileMustChange = false;
            await (Task)Invoke(profile, "RefreshAfterPasswordChangeAsync")!;
        }));
        Set(password, "Broker", services.GetRequiredService<BrokerClient>());
        Set(password, "Limiter", services.GetRequiredService<PasswordAttemptLimiter>());
        Set(password, "Client", services.GetRequiredService<ClientAddress>());
        Set(password, "BotChecks", services.GetRequiredService<BotCheckService>());
        Set(password, "FramedAudit", services.GetRequiredService<FramedAuditor>());
        Set(password, "_user", user);
        Set(password, "_current", "wrong");
        Set(password, "_new", "Fresh-Surface-77");
        Set(password, "_confirm", "Fresh-Surface-77");
        await (Task)Invoke(password, "ChangeAsync")!;
        Assert.True(profile.Profile.PasswordMustChange);
        Assert.Equal(0, notified);

        Set(password, "_current", FakeDirectory.Password);
        await (Task)Invoke(password, "ChangeAsync")!;
        Assert.False(profile.Profile.PasswordMustChange);
        Assert.NotNull(profile.Profile.PasswordExpires);
        Assert.Equal(1, notified);
        Assert.Equal("Fresh-Surface-77", portal.Directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
        Assert.Null(Get(password, "_current"));
        Assert.True((bool)Get(password, "_changed")!);
    }

    private static void Set(object component, string name, object value)
    {
        var type = component.GetType();
        if (type.GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic) is { } property)
        {
            property.SetValue(component, value);
        }
        else
        {
            type.GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(component, value);
        }
    }

    private static object? Get(object component, string name) =>
        component.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(component);

    private static object? Invoke(object component, string name) =>
        component.GetType().GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(component, null);
}
