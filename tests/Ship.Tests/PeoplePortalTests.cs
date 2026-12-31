using System.Net;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Pages;
using Ship.Portal.People;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class PeoplePortalTests
{
    private static readonly Dictionary<string, string?> PeoplePolicy = new() { ["People:Enabled"] = "true" };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static Uri Path(string path) => new(path, UriKind.Relative);

    [Fact]
    public async Task A_slow_search_doesnt_land_after_going_back_to_results_already_shown()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy);
        var services = portal.Factory.Services;
        var ct = TestContext.Current.CancellationToken;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));
        var people = services.GetRequiredService<PeopleClient>();
        var page = new PeopleSearch();
        Set(page, "People", people);
        Set(page, "AuthenticationState", Task.FromResult(new AuthenticationState(user)));
        Set(page, nameof(PeopleSearch.Options), (await people.GetOptionsAsync(user, ct)).Value!);

        // Jordan is shown; then a search for Turing is held back while the user goes back to Jordan.
        Set(page, nameof(PeopleSearch.Query), "langley");
        await ParametersSetAsync(page);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        portal.Directory.BeforePeopleSearch = query =>
        {
            if (!query.Words.Contains("turing"))
            {
                return Task.CompletedTask;
            }

            reached.SetResult();
            return release.Task;
        };
        Set(page, nameof(PeopleSearch.Query), "turing");
        var slow = ParametersSetAsync(page);
        await reached.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
        Set(page, nameof(PeopleSearch.Query), "langley");
        await ParametersSetAsync(page);
        release.SetResult();
        await slow;

        Assert.Equal(["Jordan Langley"], page.Results!.People.Select(person => person.Name));
        Assert.False((bool)typeof(PeopleSearch).GetField("_loading", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(page)!);

        static void Set(object target, string name, object value) =>
            target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.SetValue(target, value);

        static Task ParametersSetAsync(PeopleSearch page) =>
            (Task)typeof(PeopleSearch).GetMethod("OnParametersSetAsync", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(page, null)!;
    }

    [Fact]
    public async Task A_slow_lookup_for_the_previous_person_doesnt_replace_the_one_now_shown()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy);
        var services = portal.Factory.Services;
        var ct = TestContext.Current.CancellationToken;
        const string portalSession = TestBroker.PortalSession;
        var signIn = (await services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, portalSession, ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, portalSession)], "test"));
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        portal.Directory.BeforePersonLookup = id =>
        {
            if (id != FakeDirectory.Ada.Id)
            {
                return Task.CompletedTask;
            }

            reached.SetResult();
            return release.Task;
        };

        // The page's own load, driven directly: Ada's answer is held back until the page has moved on to Alan.
        var page = new PersonProfile();
        SetMember(page, nameof(PersonProfile.Id), FakeDirectory.Ada.Id);
        SetMember(page, "People", services.GetRequiredService<PeopleClient>());
        SetMember(page, "AuthenticationState", Task.FromResult(new AuthenticationState(user)));
        var first = LoadAsync(page);
        await reached.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
        SetMember(page, nameof(PersonProfile.Id), FakeDirectory.Alan.Id);
        await LoadAsync(page);
        release.SetResult();
        await first;

        Assert.Equal(FakeDirectory.Alan.Id, page.Details?.Person.Id);

        static void SetMember(object target, string name, object value) =>
            target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.SetValue(target, value);

        static Task LoadAsync(PersonProfile page) =>
            (Task)typeof(PersonProfile).GetMethod("LoadAsync", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(page, null)!;
    }

    [Theory]
    [InlineData("/people")]
    [InlineData("/people/00000000-0000-0000-0001-000000000104")]
    [InlineData("/people/00000000-0000-0000-0001-000000000104/photo")]
    public async Task People_search_needs_a_signed_in_user(string path)
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy);
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(Path(path), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("http://localhost/signin?returnUrl=", response.Headers.Location?.ToString(), StringComparison.Ordinal);
        Assert.Empty(portal.Directory.PeopleCalls);
    }

    [Fact]
    public async Task When_people_search_is_off_home_has_no_tile_for_it_and_the_page_says_its_off()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var home = await browser.GetStringAsync(Path("/"), ct);
        var page = await browser.GetStringAsync(Path("/people?q=alan"), ct);

        Assert.DoesNotContain("href=\"/people\"", home, StringComparison.Ordinal);
        Assert.DoesNotContain("aria-label=\"People\"", home, StringComparison.Ordinal);
        Assert.DoesNotContain("Look up ", home, StringComparison.Ordinal);
        Assert.Contains("People search is turned off", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Alan Turing", page, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.PeopleCalls);
    }

    [Fact]
    public async Task Home_and_the_app_bar_link_to_people_search_when_its_on()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy);
        using var browser = await SignInAsync(portal);

        var home = await browser.GetStringAsync(Path("/"), TestContext.Current.CancellationToken);

        Assert.Contains("class=\"ship-tile-link\" href=\"/people\"", home, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"People\"", home, StringComparison.Ordinal);
        Assert.Contains("Look up colleagues", home, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Search_results_show_people_with_contact_links_and_only_allowed_attributes()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var empty = await browser.GetStringAsync(Path("/people"), ct);
        var tooShort = await browser.GetStringAsync(Path("/people?q=a"), ct);
        var none = await browser.GetStringAsync(Path("/people?q=nobody"), ct);
        var page = await browser.GetStringAsync(Path("/people?q=engineer"), ct);

        Assert.Contains("Start typing to find someone.", empty, StringComparison.Ordinal);
        Assert.Contains("a search needs at least 2 characters", tooShort, StringComparison.Ordinal);
        Assert.Contains("No one matches", none, StringComparison.Ordinal);
        Assert.Contains($"href=\"/people/{FakeDirectory.Alan.Id:D}\"", page, StringComparison.Ordinal);
        Assert.Contains("Katherine Johnson", page, StringComparison.Ordinal);
        Assert.Contains("Director of Engineering", page, StringComparison.Ordinal);
        Assert.Contains("href=\"mailto:alan.turing@example.test\"", page, StringComparison.Ordinal);
        Assert.Contains("href=\"tel:+15550104\"", WebUtility.HtmlDecode(page), StringComparison.Ordinal);
        Assert.Contains($"src=\"/people/{FakeDirectory.Alan.Id:D}/photo\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Rita Retired", page, StringComparison.Ordinal);
        Assert.DoesNotContain("personal.example", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Internal note", page, StringComparison.Ordinal);
        // Only the real searches reached the directory; empty and too-short ones didn't.
        Assert.Equal(2, portal.Directory.PeopleCalls.Count(call => call.StartsWith("search", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_plain_GET_of_a_persons_card_looks_nobody_up_and_logs_nothing()
    {
        var logs = new FakeLogCollector();
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy,
            brokerServices: services => services.CaptureBrokerLogs(logs));
        using var browser = await SignInAsync(portal);

        var page = await browser.GetStringAsync(Path($"/people/{FakeDirectory.JordanPerson.Id:D}"), TestContext.Current.CancellationToken);

        Assert.DoesNotContain("IT Manager", page, StringComparison.Ordinal);
        Assert.DoesNotContain(portal.Directory.PeopleCalls, call => call.StartsWith("get ", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.GetSnapshot(), log => log.Id.Id == 9002);
    }

    [Fact]
    public async Task An_opened_card_shows_the_persons_details_and_org_chart_and_is_logged()
    {
        var logs = new FakeLogCollector();
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy,
            brokerServices: services => services.CaptureBrokerLogs(logs));
        var id = FakeDirectory.JordanPerson.Id;

        var page = await InteractiveHtml.RenderAsync<PersonProfile>(portal, "jordan.langley", $"/people/{id:D}", new() { [nameof(PersonProfile.Id)] = id });

        Assert.Contains("IT Manager", page, StringComparison.Ordinal);
        Assert.Contains("Mobile phone", page, StringComparison.Ordinal);
        Assert.Contains("href=\"tel:+15550203\"", page, StringComparison.Ordinal);
        Assert.Contains($"href=\"/people/{FakeDirectory.Grace.Id:D}\"", page, StringComparison.Ordinal);
        Assert.Contains($"href=\"/people/{FakeDirectory.Ada.Id:D}\"", page, StringComparison.Ordinal);
        Assert.Contains($"href=\"/people/{FakeDirectory.Alan.Id:D}\"", page, StringComparison.Ordinal);
        Assert.Contains("Direct reports (2)", page, StringComparison.Ordinal);
        Assert.True(page.IndexOf("Ada Byron", StringComparison.Ordinal) < page.IndexOf("Grace Hopper", StringComparison.Ordinal), "The reporting line reads from the top down.");
        Assert.DoesNotContain("Internal note", page, StringComparison.Ordinal);
        Assert.DoesNotContain("CN=Staff", page, StringComparison.Ordinal);
        Assert.Single(logs.GetSnapshot(), log => log.Id.Id == 9002);
    }

    [Fact]
    public async Task Photos_are_served_per_user_and_never_cached()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: PeoplePolicy);
        var thumbnail = TestJpeg.Thumbnail();
        var photo = TestJpeg.Photo();
        portal.Directory.PeoplePhotos[FakeDirectory.Alan.Id] = (thumbnail, photo);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var small = await browser.GetAsync(Path(PeopleEndpoints.PhotoPath(FakeDirectory.Alan.Id)), ct);
        using var large = await browser.GetAsync(Path(PeopleEndpoints.PhotoPath(FakeDirectory.Alan.Id, large: true)), ct);
        using var missing = await browser.GetAsync(Path(PeopleEndpoints.PhotoPath(FakeDirectory.Ada.Id)), ct);

        Assert.Equal(HttpStatusCode.OK, small.StatusCode);
        Assert.Equal("image/jpeg", small.Content.Headers.ContentType?.MediaType);
        Assert.True(small.Headers.CacheControl?.NoStore);
        Assert.Equal(thumbnail, await small.Content.ReadAsByteArrayAsync(ct));
        Assert.Equal(photo, await large.Content.ReadAsByteArrayAsync(ct));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Empty(await missing.Content.ReadAsByteArrayAsync(ct));
        Assert.All(portal.Directory.PeopleCalls, call => Assert.EndsWith("by jordan.langley", call, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("+1 (555) 010-4", "tel:+15550104")]
    [InlineData("555 0100 ext. 12", "tel:5550100;ext=12")]
    [InlineData("+1 555 0100 extension 12", "tel:+15550100;ext=12")]
    [InlineData("555-0100 x12", "tel:5550100;ext=12")]
    [InlineData("555.0100 #12", "tel:5550100;ext=12")]
    [InlineData("555 0100, Ext: 12", "tel:5550100;ext=12")]
    [InlineData("555 0100 ask for Bob", null)]
    [InlineData("javascript:alert(1)", null)]
    [InlineData("12", null)]
    [InlineData("1+555", null)]
    public void Phone_numbers_become_tel_links_only_when_they_are_numbers(string value, string? expected) =>
        Assert.Equal(expected, PeopleLinks.Tel(value));

    [Theory]
    [InlineData("ann@example.test", "mailto:ann@example.test")]
    [InlineData("ann@example.test?bcc=eve@example.test", null)]
    [InlineData("javascript:alert(1)//@example.test", null)]
    [InlineData("not an address", null)]
    public void Email_addresses_become_mailto_links_only_when_they_look_like_one(string value, string? expected) =>
        Assert.Equal(expected, PeopleLinks.Mailto(value));
}
