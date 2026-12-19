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
using Ship.Portal.Components.Layout;
using Ship.Portal.Settings;

namespace Ship.Tests.Hosting;

/// <summary>The look-and-feel basics that change behavior: a remembered theme, and bulk changes that start with nothing chosen.</summary>
public class ThemeAndSafetyTests
{
    [Theory]
    [InlineData(null, false)]
    [InlineData("ship-theme=dark", true)]
    [InlineData("ship-theme-system=dark", true)]
    [InlineData("ship-theme=light; ship-theme-system=dark", false)]
    [InlineData("ship-theme=dark; ship-theme-system=light", true)]
    [InlineData("ship-theme=purple; ship-theme-system=sepia", false)]
    public async Task The_remembered_theme_is_rendered_from_the_first_paint_even_on_the_plain_sign_in_page(string? cookies, bool dark)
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
        // The page has no live connection, so its button posts the other choice back.
        Assert.Matches($"name=\"mode\" value=\"{(dark ? "light" : "dark")}\"", page);
        Assert.Contains($"aria-pressed=\"{(dark ? "true" : "false")}\"", page, StringComparison.Ordinal);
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
