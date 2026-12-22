using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Rendering;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Components.Common;
using Ship.Portal.Components.Layout;
using Ship.Portal.Settings;

namespace Ship.Tests.Hosting;

/// <summary>The look-and-feel basics that change behavior: a remembered theme, and bulk changes that start with nothing chosen.</summary>
public class ThemeAndSafetyTests
{
    [Theory]
    [InlineData(null, false, "system")]
    [InlineData("ship-theme=dark", true, "dark")]
    [InlineData("ship-theme-system=dark", true, "system")]
    [InlineData("ship-theme=light; ship-theme-system=dark", false, "light")]
    [InlineData("ship-theme=dark; ship-theme-system=light", true, "dark")]
    [InlineData("ship-theme=purple; ship-theme-system=sepia", false, "system")]
    public async Task The_remembered_theme_is_rendered_from_the_first_paint_even_on_the_plain_sign_in_page(string? cookies, bool dark, string choice)
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/signin", UriKind.Relative));
        if (cookies is not null)
        {
            request.Headers.Add("Cookie", cookies);
        }

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Contains($"<html lang=\"en\" data-theme=\"{(dark ? "dark" : "light")}\">", page, StringComparison.Ordinal);
        // MudBlazor's palette is already the right one, not swapped in after the page loads.
        Assert.Contains($"--mud-palette-background: {(dark ? "rgba(11,18,32,1)" : "rgba(246,248,251,1)")};", page, StringComparison.Ordinal);
        // The page has no live connection, so its theme menu posts System, Light or Dark, with the one in use marked.
        foreach (var value in new[] { "system", "light", "dark" })
        {
            Assert.Matches($"name=\"mode\" value=\"{value}\"[^>]*aria-pressed=\"{(value == choice ? "true" : "false")}\"", page);
        }

        Assert.Contains($"aria-label=\"Theme: {char.ToUpperInvariant(choice[0])}{choice[1..]}\"", page, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("light", false)]
    [InlineData("dark", true)]
    [InlineData("system", false)]
    public async Task The_theme_menu_on_plain_pages_saves_light_or_dark_and_system_forgets_the_choice(string mode, bool dark)
    {
        using var factory = new PortalFactory();
        using var browser = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var ct = TestContext.Current.CancellationToken;
        // Dark was chosen before, so System has something to forget.
        (await PostThemeAsync(browser, "dark")).Dispose();

        using var response = await PostThemeAsync(browser, mode);
        var next = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"), value => value.StartsWith("ship-theme=", StringComparison.Ordinal));
        if (mode == "system")
        {
            Assert.StartsWith("ship-theme=;", cookie, StringComparison.Ordinal);
            Assert.Contains("expires=Thu, 01 Jan 1970", cookie, StringComparison.OrdinalIgnoreCase);
        }
        else
        {
            Assert.StartsWith($"ship-theme={mode};", cookie, StringComparison.Ordinal);
        }

        Assert.Contains($"data-theme=\"{(dark ? "dark" : "light")}\"", next, StringComparison.Ordinal);
        Assert.Matches($"name=\"mode\" value=\"{mode}\"[^>]*aria-pressed=\"true\"", next);
    }

    private static async Task<HttpResponseMessage> PostThemeAsync(HttpClient browser, string mode)
    {
        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(page),
            ["mode"] = mode,
            ["returnUrl"] = "/signin",
        });
        return await browser.PostAsync(new Uri("/theme", UriKind.Relative), content, TestContext.Current.CancellationToken);
    }

    [Theory]
    [InlineData("/signin?error=missing", "/signin?error=missing")]
    [InlineData("//evil.example/x", "/")]
    [InlineData("https://evil.example/", "/")]
    [InlineData(null, "/")]
    public async Task The_theme_button_on_plain_pages_remembers_the_choice_and_comes_back_to_the_same_page_only(string? returnUrl, string location)
    {
        using var factory = new PortalFactory();
        using var browser = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        var form = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(page),
            ["mode"] = "dark",
        };
        if (returnUrl is not null)
        {
            form["returnUrl"] = returnUrl;
        }

        using var content = new FormUrlEncodedContent(form);
        using var response = await browser.PostAsync(new Uri("/theme", UriKind.Relative), content, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(location, response.Headers.Location?.OriginalString);
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"), value => value.StartsWith("ship-theme=", StringComparison.Ordinal));
        Assert.StartsWith("ship-theme=dark;", cookie, StringComparison.Ordinal);
        var next = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        Assert.Contains("data-theme=\"dark\"", next, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_theme_button_on_plain_pages_needs_the_pages_antiforgery_token_and_ignores_unknown_themes()
    {
        using var factory = new PortalFactory();
        using var browser = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

        using (var forged = new FormUrlEncodedContent(new Dictionary<string, string> { ["mode"] = "dark" }))
        using (var response = await browser.PostAsync(new Uri("/theme", UriKind.Relative), forged, TestContext.Current.CancellationToken))
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        using var unknown = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(page),
            ["mode"] = "<script>",
        });
        using var ignored = await browser.PostAsync(new Uri("/theme", UriKind.Relative), unknown, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, ignored.StatusCode);
        Assert.False(ignored.Headers.TryGetValues("Set-Cookie", out var set) && set.Any(value => value.StartsWith("ship-theme=", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("#7c7c7c", "#000000")]
    [InlineData("#1d4ed8", "#ffffff")]
    [InlineData("#888888", "#0f172a")]
    public void Primary_button_text_reaches_4_5_to_1_on_any_accent(string accent, string text)
    {
        var theme = ShipTheme.For(accent);

        Assert.Equal(text, theme.PaletteLight.PrimaryContrastText);
        foreach (var palette in new Palette[] { theme.PaletteLight, theme.PaletteDark })
        {
            Assert.True(ShipTheme.Contrast(Hex(palette.Primary), Hex(palette.PrimaryContrastText)) >= 4.5);
        }
    }

    [Theory]
    [InlineData("#ffffff")]
    [InlineData("#fef08a")]
    [InlineData("#000000")]
    [InlineData("#1d4ed8")]
    public void Focus_rings_and_links_drawn_in_the_accent_stay_visible_in_both_themes(string accent)
    {
        var theme = ShipTheme.For(accent);

        Assert.True(ShipTheme.Contrast(Hex(theme.PaletteLight.Primary), ShipTheme.LightBackground) >= 3);
        Assert.True(ShipTheme.Contrast(Hex(theme.PaletteDark.Primary), ShipTheme.DarkSurface) >= 3);
    }

    [Fact]
    public void Settings_refuse_an_accent_too_light_to_see_but_a_saved_one_still_loads()
    {
        using var folder = new TempDirectory();
        File.WriteAllText(Path.Combine(folder.Path, "branding.json"), """{"siteName":"Lovelace Family","tagline":"","accentColor":"#fafafa"}""");

        Assert.NotNull(BrandingStore.Check("SHIP", null, "#fafafa"));
        Assert.NotNull(BrandingStore.Check("SHIP", null, "#a3a3a3"));
        Assert.Null(BrandingStore.Check("SHIP", null, "#7c7c7c"));
        Assert.Equal("Lovelace Family", new BrandingStore(folder.Path).Current.SiteName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("#f50000")]
    [InlineData("#7c7c7c")]
    [InlineData("#888888")]
    [InlineData("#1d4ed8")]
    [InlineData("#ffffff")]
    [InlineData("#000000")]
    public void Primary_button_text_stays_readable_along_the_whole_gradient(string? accent)
    {
        var theme = ShipTheme.For(accent);

        foreach (var palette in new Palette[] { theme.PaletteLight, theme.PaletteDark })
        {
            var (from, to, text) = (palette.Primary, palette.Secondary, Hex(palette.PrimaryContrastText));
            for (var step = 0; step <= 10; step++)
            {
                var along = new MudBlazor.Utilities.MudColor(
                    (byte)Math.Round(from.R + ((to.R - from.R) * step / 10.0)),
                    (byte)Math.Round(from.G + ((to.G - from.G) * step / 10.0)),
                    (byte)Math.Round(from.B + ((to.B - from.B) * step / 10.0)),
                    (byte)255);
                Assert.True(ShipTheme.Contrast(Hex(along), text) >= 4.5, $"{Hex(along)} under {text}");
            }
        }
    }

    private static string Hex(MudBlazor.Utilities.MudColor color) => color.ToString(MudBlazor.Utilities.MudColorOutputFormats.Hex);

    // The shared design tokens (docs/branding/tokens.md) as the default theme, with no accent set.
    [Theory]
    [InlineData(false, "#1d4ed8", "#ffffff", "#ffffff", "#7b8794", "#15803d #166534 #ffffff", "#b45309 #92400e #ffffff", "#b91c1c #991b1b #ffffff", "#1d4ed8 #1e40af #ffffff")]
    [InlineData(true, "#60a5fa", "#0f172a", "#111a2e", "#64748b", "#4ade80 #86efac #0f172a", "#fbbf24 #fcd34d #0f172a", "#fca5a5 #fecaca #0f172a", "#93c5fd #bfdbfe #0f172a")]
    public void The_default_theme_uses_the_shared_design_tokens(
        bool dark, string primary, string onPrimary, string surface, string inputBorder, string success, string warning, string danger, string info)
    {
        var theme = ShipTheme.For(null);
        Palette palette = dark ? theme.PaletteDark : theme.PaletteLight;

        Assert.Equal(primary, Hex(palette.Primary));
        Assert.Equal(onPrimary, Hex(palette.PrimaryContrastText));
        Assert.Equal(surface, Hex(palette.Surface));
        Assert.Equal(inputBorder, Hex(palette.LinesInputs));
        Assert.Equal(success, $"{Hex(palette.Success)} {Hex(palette.SuccessDarken)} {Hex(palette.SuccessContrastText)}");
        Assert.Equal(warning, $"{Hex(palette.Warning)} {Hex(palette.WarningDarken)} {Hex(palette.WarningContrastText)}");
        Assert.Equal(danger, $"{Hex(palette.Error)} {Hex(palette.ErrorDarken)} {Hex(palette.ErrorContrastText)}");
        Assert.Equal(info, $"{Hex(palette.Info)} {Hex(palette.InfoDarken)} {Hex(palette.InfoContrastText)}");
    }

    [Theory]
    [InlineData("https://home.example.test", null)]
    [InlineData("https://home.example.test/apps?tab=2#/dashboard", null)]
    [InlineData("https://home.example.test/#/subscriptions", null)]
    [InlineData("https://home.example.test/#description", null)]
    [InlineData("http://192.168.1.10:8080/", null)]
    [InlineData("http://10.0.0.5", null)]
    [InlineData("http://172.20.1.1", null)]
    [InlineData("http://[fd12:3456::5]/", null)]
    [InlineData("http://home.example.test", "Use an https address")]
    [InlineData("http://8.8.8.8", "Use an https address")]
    [InlineData("http://100.100.1.1", "Use an https address")]
    [InlineData("http://nas.local", "Use an https address")]
    [InlineData("http://169.254.169.254", "Use an https address")]
    [InlineData("http://[fe80::1]/", "Use an https address")]
    [InlineData("https://localhost:8443", "device the link is opened on")]
    [InlineData("http://127.0.0.1", "device the link is opened on")]
    [InlineData("https://[::1]/", "device the link is opened on")]
    [InlineData("https://127.0.0.1./", "device the link is opened on")]
    [InlineData("https://0.0.0.0/", "device the link is opened on")]
    [InlineData("https://[::]/", "device the link is opened on")]
    [InlineData("https://user:secret@home.example.test/", "full address")]
    [InlineData("https://home.example.test@evil.example/", "full address")]
    [InlineData("javascript:alert(1)", "full address")]
    [InlineData("JavaScript://home.example.test/%0Aalert(1)", "full address")]
    [InlineData("data:text/html,hi", "full address")]
    [InlineData("//home.example.test", "full address")]
    [InlineData("https://[::1%11]/", "full address")]
    [InlineData("https://[::%2511]/", "full address")]
    [InlineData("https://home.ex\u200Dample.test/", "full address")]
    [InlineData("https://a\u2488.example.test/", "full address")]
    [InlineData("home.example.test", "full address")]
    [InlineData("https://home.example.test/#javascript:alert(1)", "after #")]
    [InlineData("https://home.example.test/#%3Cimg%20src=x%3E", "after #")]
    [InlineData("https://home.example.test/#java%09script:alert(1)", "after #")]
    public void The_home_portal_link_is_https_or_plain_http_to_a_private_address_only(string url, string? problem)
    {
        var found = BrandingStore.HomePortalProblem(url, null);

        if (problem is null)
        {
            Assert.Null(found);
        }
        else
        {
            Assert.Contains(problem, found, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_home_portal_name_is_short_plain_text_and_defaults_to_Home()
    {
        using var folder = new TempDirectory();
        var store = new BrandingStore(folder.Path);

        Assert.Null(BrandingStore.HomePortalProblem(null, null));
        Assert.Null(BrandingStore.HomePortalProblem("  ", "  "));
        Assert.NotNull(BrandingStore.HomePortalProblem(null, "Lovelace Home"));
        Assert.NotNull(BrandingStore.HomePortalProblem("https://home.example.test", "Lovelace\nHome"));
        Assert.NotNull(BrandingStore.HomePortalProblem("https://home.example.test", new string('a', 41)));
        Assert.NotNull(BrandingStore.HomePortalProblem("https://home.example.test/" + new string('a', 2048), null));
        // 1,000 characters typed, but each is six once escaped, and the escaped form is what's saved and shown.
        Assert.NotNull(BrandingStore.HomePortalProblem("https://home.example.test/" + new string('\u00e9', 1000), null));
        Assert.Null(store.Current.HomePortal);

        store.Save("SHIP", null, null, " https://Home.Example.test ", "  ");

        Assert.Equal(new HomePortalLink("https://home.example.test/", "Home"), store.Current.HomePortal);
        Assert.Equal("Back to Home", store.Current.HomePortal!.BackText);
        // The audit line names where the link goes, never a share token in its path, query or fragment.
        Assert.Equal("https://home.example.test:8443", BrandingStore.HomePortalOrigin("https://home.example.test:8443/share/abc?token=secret#key=1"));
        Assert.Equal("none", BrandingStore.HomePortalOrigin(null));
        // Saving the name, tagline and accent alone (the PWM import) keeps the link.
        store.Save("Lovelace Family", null, null);
        Assert.Equal("https://home.example.test/", new BrandingStore(folder.Path).Current.HomePortal?.Url);
        store.Save("SHIP", null, null, null, null);
        Assert.Null(store.Current.HomePortal);
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("https://home.ex\u200Dample.test/")]
    public void A_hand_edited_home_portal_link_SHIP_would_refuse_is_dropped_and_the_rest_of_the_look_stays(string url)
    {
        using var folder = new TempDirectory();
        File.WriteAllText(Path.Combine(folder.Path, "branding.json"),
            $$"""{"siteName":"Lovelace Family","tagline":"","homePortalUrl":{{System.Text.Json.JsonSerializer.Serialize(url)}},"homePortalName":"Home"}""");

        var branding = new BrandingStore(folder.Path).Current;

        Assert.Equal("Lovelace Family", branding.SiteName);
        Assert.Null(branding.HomePortalUrl);
        Assert.Null(branding.HomePortal);
    }

    [Fact]
    public async Task The_app_bar_links_back_to_the_home_portal_in_the_same_tab_only_when_one_is_set()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();
        var ct = TestContext.Current.CancellationToken;

        var without = await client.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);
        factory.Services.GetRequiredService<BrandingStore>().Save("SHIP", null, null, "https://home.example.test", "Lovelace Home");
        var with = await client.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);

        Assert.DoesNotContain("ship-home-portal", without, StringComparison.Ordinal);
        Assert.DoesNotContain("noreferrer", without, StringComparison.Ordinal);
        var link = Assert.Single(HomeLinks(with));
        Assert.Contains("rel=\"noopener noreferrer\"", link, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Lovelace Home\"", link, StringComparison.Ordinal);
        // The same tab, or the whole tab when SHIP is shown in a frame.
        Assert.Contains("target=\"_top\"", link, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_phone_account_menu_links_back_to_the_home_portal_only_when_one_is_set()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        (await PortalWithBroker.PostSignInAsync(browser, "josh.lovelace", Broker.FakeDirectory.Password)).Dispose();

        var without = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        portal.Factory.Services.GetRequiredService<BrandingStore>().Save("SHIP", null, null, "http://192.168.1.10:8080", null);
        var with = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Empty(HomeLinks(without, "http://192.168.1.10:8080/"));
        // The wide app bar's button, and the item in the plain-HTML account menu phones get until the page is live.
        var links = HomeLinks(with, "http://192.168.1.10:8080/");
        Assert.Equal(2, links.Count);
        Assert.All(links, link => Assert.Contains("rel=\"noopener noreferrer\"", link, StringComparison.Ordinal));
        Assert.All(links, link => Assert.Contains("target=\"_top\"", link, StringComparison.Ordinal));
        Assert.Contains(links, link => link.Contains("ship-account-static-item", StringComparison.Ordinal));
        Assert.Matches(new System.Text.RegularExpressions.Regex(
            "<a href=\"http://192\\.168\\.1\\.10:8080/\" target=\"_top\" rel=\"noopener noreferrer\" class=\"ship-account-static-item\">.*?Home</a>",
            System.Text.RegularExpressions.RegexOptions.Singleline), with);
    }

    [Fact]
    public async Task Success_pages_offer_a_way_back_to_the_home_portal_only_when_one_is_set()
    {
        using var factory = new PortalFactory();
        await using var scope = factory.Services.CreateAsyncScope();
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        var render = () => renderer.Dispatcher.InvokeAsync(async () => (await renderer.RenderComponentAsync<HomePortalBackButton>()).ToHtmlString());

        var without = await render();
        factory.Services.GetRequiredService<BrandingStore>().Save("SHIP", null, null, "https://home.example.test/", "Lovelace Home");
        var with = WebUtility.HtmlDecode(await render());

        Assert.Equal(string.Empty, without.Trim());
        Assert.Matches("<a[^>]*href=\"https://home.example.test/\"[^>]*rel=\"noopener noreferrer\"", with);
        Assert.Contains("target=\"_top\"", with, StringComparison.Ordinal);
        Assert.Contains("Back to Lovelace Home", with, StringComparison.Ordinal);
    }

    private static List<string> HomeLinks(string html, string url = "https://home.example.test/") =>
        [.. System.Text.RegularExpressions.Regex.Matches(html, $"<a[^>]*href=\"{System.Text.RegularExpressions.Regex.Escape(url)}\"[^>]*>").Select(match => match.Value)];

    [Fact]
    public async Task A_bulk_change_starts_with_no_action_chosen_so_nothing_can_be_previewed_until_the_admin_picks_one()
    {
        using var factory = new PortalFactory();
        await using var scope = factory.Services.CreateAsyncScope();
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/admin/queries/run/locked-out-users");
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());

        var html = WebUtility.HtmlDecode(await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<BulkDialogHost>()).ToHtmlString()));

        Assert.Contains("What should happen to the 2 selected objects?", html, StringComparison.Ordinal);
        Assert.Contains("Disable", html, StringComparison.Ordinal);
        Assert.DoesNotMatch("<input[^>]*type=\"radio\"[^>]*\\bchecked\\b", html);
        Assert.Matches("<button[^>]*\\bdisabled\\b[^>]*>(\\s*<span[^>]*>)*\\s*Preview changes", html);
    }

    /// <summary>The bulk dialog as the results page shows it, for two selected users.</summary>
    private sealed class BulkDialogHost : ComponentBase
    {
        [Inject]
        private IDialogService Dialogs { get; set; } = default!;

        protected override async Task OnInitializedAsync()
        {
            // Once the provider below has rendered and listens for dialogs.
            await Task.Yield();
            _ = Dialogs.ShowAsync<BulkActionDialog>("Change selected objects", new DialogParameters<BulkActionDialog>
            {
                { x => x.Principal, new ClaimsPrincipal(new ClaimsIdentity("test")) },
                {
                    x => x.Targets, new List<AdminObjectSummary>
                    {
                        new(Guid.NewGuid(), AdminObjectKind.User, "Bob Locked", "CN=Bob Locked,OU=Staff,DC=example,DC=test", "example.test/Staff"),
                        new(Guid.NewGuid(), AdminObjectKind.User, "Ann Example", "CN=Ann Example,OU=Staff,DC=example,DC=test", "example.test/Staff"),
                    }
                },
                { x => x.Options, new AdminBulkOptions(true, 500, ["department"], true) },
            });
        }

        protected override void BuildRenderTree(RenderTreeBuilder builder)
        {
            builder.OpenComponent<MudDialogProvider>(0);
            builder.CloseComponent();
        }
    }
}
