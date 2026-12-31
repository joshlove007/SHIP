using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;
using Ship.Portal.Profile;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;
using SignInActivityCard = Ship.Portal.Components.Admin.SignInActivityCard;

namespace Ship.Tests;

public class AdminPortalTests
{
    private static AdminObjectSummary Listed(Guid id, string name, bool enabled = true) =>
        new(id, AdminObjectKind.User, name, $"CN={name},OU=Staff,DC=example,DC=test", "example.test/Staff", Enabled: enabled);

    [Theory]
    [InlineData(false, true, null)]
    [InlineData(false, false, "That query doesn't exist.")]
    [InlineData(true, true, "That query doesn't exist.")]
    public void A_query_pages_error_about_the_last_query_goes_when_the_route_changes(bool canRetry, bool routeChanged, string? kept)
    {
        Assert.Equal(kept, Ship.Portal.Components.Pages.Admin.QueryRun.ErrorForRoute("That query doesn't exist.", canRetry, routeChanged));
    }

    // Monday 08:00 is cell 32. Wide grid: hours run across; sideways (phones): hours run down, days across.
    [Theory]
    [InlineData("ArrowRight", false, 33)]
    [InlineData("ArrowDown", false, 56)]
    [InlineData("ArrowRight", true, 56)]
    [InlineData("ArrowDown", true, 33)]
    [InlineData("ArrowLeft", true, 8)]
    [InlineData("ArrowUp", true, 31)]
    [InlineData("End", true, 47)]
    public void The_logon_hours_arrow_keys_follow_the_grid_on_screen(string key, bool sideways, int next) =>
        Assert.Equal(next, Ship.Portal.Components.Admin.LogonHoursDialog.NextCell(32, key, sideways));

    [Fact]
    public void A_new_object_is_only_created_with_the_options_of_the_destination_shown()
    {
        var (staff, sales) = (Guid.NewGuid(), Guid.NewGuid());
        var loaded = Ship.Portal.Components.Pages.Admin.NewObject.OptionsKeyFor(AdminNewObjectKind.OrganizationalUnit, staff);

        // The admin picked Sales while Staff's options are still the last ones loaded.
        Assert.True(Ship.Portal.Components.Pages.Admin.NewObject.OptionsAreCurrent(loaded, AdminNewObjectKind.OrganizationalUnit, staff));
        Assert.False(Ship.Portal.Components.Pages.Admin.NewObject.OptionsAreCurrent(loaded, AdminNewObjectKind.OrganizationalUnit, sales));
        Assert.False(Ship.Portal.Components.Pages.Admin.NewObject.OptionsAreCurrent(loaded, AdminNewObjectKind.Group, staff));
        Assert.False(Ship.Portal.Components.Pages.Admin.NewObject.OptionsAreCurrent(null, AdminNewObjectKind.OrganizationalUnit, staff));
    }

    [Theory]
    [InlineData("1A2B3C4D", "1a2b3c4d", true)]
    [InlineData("1A2B3C4D", "{1a2b3c4d}", true)]
    [InlineData("1A2B3C4D", "5E6F7A8B", false)]
    [InlineData("1A2B3C4D", null, false)]
    public void Find_with_the_key_already_in_the_address_looks_it_up_again(string query, string? currentId, bool again)
    {
        // Navigating to the same address changes nothing, so after a failed lookup Find would never retry.
        Assert.Equal(again, Ship.Portal.Components.Pages.Admin.BitLockerFind.SearchesAgain(query, currentId));
    }

    private sealed class TestNavigation : Microsoft.AspNetCore.Components.NavigationManager
    {
        public TestNavigation(string start) => Initialize("http://localhost/", "http://localhost" + start);

        public void Go(string relative)
        {
            Uri = ToAbsoluteUri(relative).ToString();
            NotifyLocationChanged(false);
        }

        protected override void NavigateToCore(string uri, Microsoft.AspNetCore.Components.NavigationOptions options) => Go(uri);
    }

    [Fact]
    public void An_object_opened_from_a_list_links_back_to_that_search_and_shows_its_row_again()
    {
        var bob = FakeDirectory.LockedBob.Summary.Id;
        var navigation = new TestNavigation("/admin/users?q=bob&page=1");
        using var shell = new Ship.Portal.Components.Admin.AdminShell(navigation);
        shell.Describe("Users");

        navigation.Go($"/admin/users/{bob:D}?tab=groups");
        shell.DescribeObject("Bob Locked", bob, AdminObjectKind.User);

        Assert.Equal("/admin/users", shell.Section);
        var back = Assert.Single(shell.Before);
        Assert.Equal(("Users", "/admin/users?q=bob&page=1"), (back.Label, back.Url));

        // A group opened from Bob's Groups section stays under Users, with the whole way back.
        navigation.Go($"/admin/objects/{FakeDirectory.StaffGroupId:D}");
        shell.DescribeObject("Staff", FakeDirectory.StaffGroupId, AdminObjectKind.Group);
        Assert.Equal("/admin/users", shell.Section);
        Assert.Equal(["/admin/users?q=bob&page=1", $"/admin/users/{bob:D}?tab=groups"], shell.Before.Select(place => place.Url));

        // Back on the search (its link or the browser's Back): the same address, and Bob's row once.
        navigation.Go("/admin/users?q=bob&page=1");
        Assert.Empty(shell.Before);
        Assert.Equal(bob, shell.TakeFocus());
        Assert.Null(shell.TakeFocus());
    }

    [Fact]
    public void An_object_page_is_in_the_section_it_was_opened_from_and_otherwise_its_kinds()
    {
        var workstation = FakeDirectory.WorkstationId;
        var navigation = new TestNavigation("/admin/browse");
        using var shell = new Ship.Portal.Components.Admin.AdminShell(navigation);

        navigation.Go($"/admin/objects/{workstation:D}");
        shell.DescribeObject("WS-ANN", workstation, AdminObjectKind.Computer);
        Assert.Equal("/admin/browse", shell.Section);
        Assert.True(shell.Browsing);

        navigation.Go("/admin/computers?q=ws");
        navigation.Go($"/admin/objects/{workstation:D}?tab=laps");
        shell.DescribeObject("WS-ANN", workstation, AdminObjectKind.Computer);
        Assert.Equal("/admin/computers", shell.Section);
        Assert.False(shell.Browsing);

        // Opened directly (a pasted link), or after leaving the console: by kind, with no way back to make up.
        navigation.Go("/me");
        Assert.Null(shell.Section);
        navigation.Go($"/admin/objects/{workstation:D}");
        shell.DescribeObject("WS-ANN", workstation, AdminObjectKind.Computer);
        Assert.Equal("/admin/computers", shell.Section);
        Assert.Empty(shell.Before);

        navigation.Go($"/admin/objects/{FakeDirectory.StaffOuId:D}");
        Assert.Equal("/admin/computers", shell.Section);
        shell.DescribeObject("Staff", FakeDirectory.StaffOuId, AdminObjectKind.OrganizationalUnit);
        Assert.True(shell.Browsing);

        // An OU from another section's list (Deleted's "Was in") stays in that section but browses by location.
        navigation.Go("/admin/deleted");
        Assert.False(shell.Browsing);
        navigation.Go($"/admin/objects/{FakeDirectory.StaffOuId:D}");
        shell.DescribeObject("Staff", FakeDirectory.StaffOuId, AdminObjectKind.OrganizationalUnit);
        Assert.Equal("/admin/deleted", shell.Section);
        Assert.True(shell.Browsing);

        navigation.Go("/admin/new/group");
        Assert.Equal("/admin/groups", shell.Section);
        Assert.Empty(shell.Before);
    }

    [Fact]
    public void A_container_selection_is_emptied_for_another_view_and_frozen_while_one_loads_or_after_one_failed()
    {
        var selection = new Ship.Portal.Components.Admin.ContainerSelection();
        var ann = Listed(Guid.NewGuid(), "Ann");
        Assert.False(selection.CanAct);
        selection.Loading("staff|1");
        selection.Loaded("staff|1", [ann]);
        selection.Selected.Add(ann);
        Assert.True(selection.CanAct);

        // The next page: what was selected on this one is gone, and nothing can be moved until it's there.
        selection.Loading("staff|2");
        Assert.Empty(selection.Selected);
        Assert.False(selection.CanAct);
        selection.Selected.Add(ann);
        selection.Loaded("staff|2", [Listed(Guid.NewGuid(), "Bob")]);
        Assert.Empty(selection.Selected);

        selection.Loading("staff|3");
        selection.LoadFailed();
        Assert.False(selection.CanAct);
    }

    [Fact]
    public void Reloading_the_same_view_keeps_the_selection_as_the_refreshed_objects()
    {
        var selection = new Ship.Portal.Components.Admin.ContainerSelection();
        var id = Guid.NewGuid();
        var before = Listed(id, "Ann");
        selection.Loading("staff|1");
        selection.Loaded("staff|1", [before]);
        selection.Selected.Add(before);

        // Ann was disabled meanwhile: a different record, the same object.
        var after = before with { Enabled = false };
        selection.Loading("staff|1");
        selection.Loaded("staff|1", [after, Listed(Guid.NewGuid(), "Bob")]);

        Assert.Contains(after, selection.Selected);
        Assert.Same(after, Assert.Single(selection.Selected));
    }

    [Theory]
    // An address with adv=1 the list didn't ask for (Back or Forward to a list shown with Advanced, a pasted link): the switch turns on.
    [InlineData(true, false, null, true, null, false)]
    // The switch is on and the address doesn't say so (the menu, an OU opened from the tree): it stays on, and the address says it.
    [InlineData(false, true, null, true, null, true)]
    // The list's own adv=1 arrived after the switch was turned off again: the address follows the switch.
    [InlineData(true, false, true, false, null, true)]
    // The list's own update arrived and matches.
    [InlineData(false, false, false, false, null, false)]
    [InlineData(true, true, true, true, null, false)]
    // Still on its way: the rows follow the switch meanwhile.
    [InlineData(false, false, true, false, true, false)]
    public void A_container_lists_Advanced_switch_comes_back_from_the_address_and_then_the_address_follows_it(
        bool inAddress, bool switchedOn, bool? asked, bool advanced, bool? stillAsked, bool updateAddress) =>
        Assert.Equal((advanced, stillAsked, updateAddress), Ship.Portal.Components.Admin.ContainerContents.AdvancedFor(inAddress, switchedOn, asked));

    [Fact]
    public void A_users_row_action_runs_only_while_its_row_is_still_in_the_results_shown()
    {
        var bob = FakeDirectory.LockedBob.Summary;
        var results = new AdminUserSearchResult([bob], 0, 25, false);

        Assert.True(Ship.Portal.Components.Pages.Admin.Users.StillShown("bob\n0", "bob\n0", results, bob.Id));
        // Back or Forward moved the list on while the confirmation was open, or its rows aren't loaded yet.
        Assert.False(Ship.Portal.Components.Pages.Admin.Users.StillShown("bob\n0", "bob\n1", results, bob.Id));
        Assert.False(Ship.Portal.Components.Pages.Admin.Users.StillShown("bob\n0", "bob\n0", null, bob.Id));
        Assert.False(Ship.Portal.Components.Pages.Admin.Users.StillShown("bob\n0", "bob\n0", results with { Users = [] }, bob.Id));
    }

    [Fact]
    public void A_users_lock_state_read_again_is_dropped_when_something_newer_was_shown_meanwhile()
    {
        var bob = FakeDirectory.LockedBob;
        var unlocked = bob with { Summary = bob.Summary with { LockedOut = false } };

        Assert.True(Ship.Portal.Components.Pages.Admin.UserDetail.KeepsRefresh(bob, bob, busy: false, bob.Summary.Id, bob.Summary.Id));
        // An Unlock finished (an equal record isn't enough: it has to be the very snapshot the read started from), one is
        // still running, or the page moved to another user.
        Assert.False(Ship.Portal.Components.Pages.Admin.UserDetail.KeepsRefresh(bob, unlocked, busy: false, bob.Summary.Id, bob.Summary.Id));
        Assert.False(Ship.Portal.Components.Pages.Admin.UserDetail.KeepsRefresh(bob, bob with { }, busy: false, bob.Summary.Id, bob.Summary.Id));
        Assert.False(Ship.Portal.Components.Pages.Admin.UserDetail.KeepsRefresh(bob, bob, busy: true, bob.Summary.Id, bob.Summary.Id));
        Assert.False(Ship.Portal.Components.Pages.Admin.UserDetail.KeepsRefresh(bob, bob, busy: false, bob.Summary.Id, Guid.NewGuid()));
    }

    private const string AdminSession = "portal-session-0123456789";

    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    [Fact]
    public async Task Browsing_shows_one_Advanced_switch_on_the_list_or_else_in_the_tree()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);
        static int Switches(string page) => System.Text.RegularExpressions.Regex.Count(page, "ship-sr-only\">: also show objects and containers ADUC");

        var browse = await GetAsync("/admin/browse");
        var contents = await GetAsync($"/admin/objects/{FakeDirectory.StaffOuId:D}");
        var overview = await GetAsync($"/admin/objects/{FakeDirectory.StaffOuId:D}?tab=overview");
        var filtered = await GetAsync("/admin/browse?q=Sta&page=1&adv=1");

        // The filter comes back from the address (as after Back from an object opened from the list).
        Assert.Contains("value=\"Sta\"", filtered, StringComparison.Ordinal);
        Assert.DoesNotContain("value=\"Sta\"", browse, StringComparison.Ordinal);
        // Beside a list with the switch, the tree's own is only for its drawer on narrow screens.
        Assert.Equal(2, Switches(browse));
        Assert.Contains("here and in the tree", browse, StringComparison.Ordinal);
        Assert.Contains("ship-tree-advanced listed", browse, StringComparison.Ordinal);
        Assert.Contains("ship-tree-advanced listed", contents, StringComparison.Ordinal);
        // No list on this tab: the tree's switch is the one.
        Assert.Equal(1, Switches(overview));
        Assert.DoesNotContain("here and in the tree", overview, StringComparison.Ordinal);
        Assert.DoesNotContain("ship-tree-advanced listed", overview, StringComparison.Ordinal);
    }

    [Fact]
    public void A_reset_receipt_claims_only_what_the_account_shows_now()
    {
        var bob = FakeDirectory.LockedBob;
        var unlocked = bob with { Summary = bob.Summary with { LockedOut = false }, PasswordMustChange = true };

        var full = Ship.Portal.Components.Admin.ResetPasswordDialog.Receipt(mustChange: true, unlock: true, notified: "b***@example.test", generated: true, unlocked);
        // Partly applied: the password changed, but the account read afterwards is still locked and needn't change it.
        var partial = Ship.Portal.Components.Admin.ResetPasswordDialog.Receipt(mustChange: true, unlock: true, notified: null, generated: false, bob);
        var unread = Ship.Portal.Components.Admin.ResetPasswordDialog.Receipt(mustChange: false, unlock: true, notified: null, generated: false, now: null);
        var notAsked = Ship.Portal.Components.Admin.ResetPasswordDialog.Receipt(mustChange: false, unlock: false, notified: null, generated: false, bob);

        Assert.All(full.Take(3), line => Assert.Equal(StatusTone.Success, line.Tone));
        Assert.Contains("doesn't confirm it was sent or arrived", full[^1].Text, StringComparison.Ordinal);
        Assert.Equal(StatusTone.Success, partial[0].Tone);
        Assert.Equal([StatusTone.Warning, StatusTone.Warning], partial.Skip(1).Select(line => line.Tone));
        Assert.Contains("unlock isn't confirmed", unread[1].Text, StringComparison.Ordinal);
        Assert.Contains("still locked out", notAsked[1].Text, StringComparison.Ordinal);
    }

    [Fact]
    public void An_admin_resets_checklist_marks_only_ships_warning_rules_as_recommended_whatever_is_typed()
    {
        var policy = new PasswordPolicy(10, true, 24, TimeSpan.Zero, null)
        {
            Quality = new PasswordQualityRules(12, 3, 3, true, true, ChecksBannedWords: false, ChecksBreaches: false, PasswordRuleMode.Warn),
        };

        foreach (var typed in new[] { "", "Short1!", "A-much-longer-Passw0rd" })
        {
            var check = new PasswordCheck(policy, typed, "ann", "Ann Example", ForSomeoneElse: true) { AsksTwice = false };
            var levels = check.Rules.ToDictionary(rule => rule.Description, rule => PasswordChecklist.Recommended(check, rule));

            // The longer minimum is advice above the domain's (its line says so); complexity and names stay required.
            Assert.True(levels["At least 12 characters (10 required)"], typed);
            Assert.False(levels["At least 3 of: uppercase, lowercase, digit, symbol"], typed);
            Assert.False(levels.Single(level => level.Key.StartsWith("Doesn't contain their username", StringComparison.Ordinal)).Value, typed);
        }
    }
    [Fact]
    public void A_bulk_action_from_the_users_list_only_takes_users_in_the_results_shown()
    {
        var (ann, bob) = (FakeDirectory.Ann.Summary, FakeDirectory.LockedBob.Summary);
        var stale = bob with { Id = Guid.NewGuid(), DisplayName = "Someone from an older search" };

        // Ticked while an older answer's rows were still on screen: only who the current results list counts.
        var targets = Ship.Portal.Components.Pages.Admin.Users.BulkTargets([stale, bob, ann], [ann, bob]);

        Assert.Equal([ann.Id, bob.Id], targets.Select(target => target.Id));
        Assert.All(targets, target => Assert.Equal(AdminObjectKind.User, target.Kind));
        Assert.Empty(Ship.Portal.Components.Pages.Admin.Users.BulkTargets([stale], [ann, bob]));
    }
    [Theory]
    [InlineData(false, false, "Reset password")]
    [InlineData(true, false, "Reset and unlock")]
    [InlineData(true, true, "Reset and unlock anyway")]
    public void The_reset_button_says_what_it_does(bool unlocks, bool warned, string text) =>
        Assert.Equal(text, Ship.Portal.Components.Admin.ResetPasswordDialog.SubmitText(unlocks, warned));

    [Fact]
    public async Task Users_have_row_actions_and_links_to_the_state_queries_and_a_locked_account_says_what_to_do_next()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var users = WebUtility.HtmlDecode(await GetAsync("/admin/users"));
        var bob = WebUtility.HtmlDecode(await GetAsync($"/admin/users/{FakeDirectory.LockedBob.Summary.Id:D}"));
        var ann = WebUtility.HtmlDecode(await GetAsync($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}"));

        Assert.Contains("aria-label=\"Actions for Bob Locked\"", users, StringComparison.Ordinal);
        Assert.Contains("Sort by name or location", users, StringComparison.Ordinal);
        Assert.Matches("Locked out( since [^<]+)? · Account enabled", bob);
        Assert.Contains("That's the evidence, not the cause.", bob, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/users/{FakeDirectory.LockedBob.Summary.Id:D}#sign-ins\"", bob, StringComparison.Ordinal);
        Assert.Contains($"object={FakeDirectory.LockedBob.Summary.Id:D}", bob, StringComparison.Ordinal);
        Assert.Contains("Reset and unlock…", bob, StringComparison.Ordinal);
        Assert.DoesNotContain("evidence, not the cause", ann, StringComparison.Ordinal);
    }
    [Fact]
    public async Task The_console_needs_a_signed_in_user()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri("/admin/users", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("http://localhost/signin?returnUrl=%2Fadmin%2Fusers", response.Headers.Location?.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Other Admins", "Directory admins only")]
    [InlineData(null, "The directory admin console is turned off")]
    public async Task Non_admins_are_refused_and_see_no_directory_data(string? group, string message)
    {
        // No group means the key is left out of policy.json entirely; a null value would be refused as malformed.
        var policy = group is null ? new Dictionary<string, string?>() : new Dictionary<string, string?> { ["Admin:Group"] = group };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var response = await browser.GetAsync(new Uri("/admin/users?q=ann", UriKind.Relative), ct);
        var page = await response.Content.ReadAsStringAsync(ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);
        using var objectPage = await browser.GetAsync(new Uri($"/admin/objects/{FakeDirectory.StaffGroupId:D}", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, objectPage.StatusCode);
        Assert.Contains(message, page, StringComparison.Ordinal);
        // The browser tab is named too, so a screen reader has something to announce.
        Assert.Contains($"<title>{message} ", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", page, StringComparison.Ordinal);
        // No console menu either: its links only come after the broker says yes.
        Assert.DoesNotContain("Directory admin sections", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/groups\"", page, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.AdminCalls);
        Assert.Empty(portal.Directory.RequestedAttributes);
        Assert.DoesNotContain("aria-label=\"Directory admin\"", home, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Outside_the_allowed_networks_the_console_and_settings_say_so_and_self_service_still_works()
    {
        // The test server reports no client address, which counts as outside.
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["Admin:AllowedNetworks:0"] = "10.0.0.0/8" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var users = await browser.GetAsync(new Uri("/admin/users?q=ann", UriKind.Relative), ct);
        using var settings = await browser.GetAsync(new Uri("/settings/Admin", UriKind.Relative), ct);
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Forbidden, users.StatusCode);
        Assert.Contains("only available from your network", await users.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, settings.StatusCode);
        Assert.Contains("only available from your network", await settings.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
        Assert.DoesNotContain("aria-label=\"Directory admin\"", home, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.AdminCalls);
    }

    [Fact]
    public async Task Without_a_live_connection_the_phone_account_menu_still_signs_out_and_switches_dark_mode()
    {
        // Every page is plain HTML until its connection starts, and some (the recovery codes) stay that way.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), TestContext.Current.CancellationToken);

        var start = home.IndexOf("<details class=\"ship-account-static\"", StringComparison.Ordinal);
        Assert.True(start >= 0);
        var menu = home[start..home.IndexOf("</details>", start, StringComparison.Ordinal)];
        Assert.Contains("href=\"/me\"", menu, StringComparison.Ordinal);
        Assert.Contains("action=\"/theme\"", menu, StringComparison.Ordinal);
        Assert.Contains("action=\"/auth/signout\"", menu, StringComparison.Ordinal);
        Assert.Equal(2, menu.Split("__RequestVerificationToken").Length - 1);
    }

    [Fact]
    public async Task Admins_get_the_console_link_the_user_list_and_user_details()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var ann = FakeDirectory.Ann.Summary.Id.ToString("D");

        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);
        var users = await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), ct);
        var search = await browser.GetStringAsync(new Uri("/admin/users?q=bob", UriKind.Relative), ct);
        var details = await browser.GetStringAsync(new Uri($"/admin/users/{ann}", UriKind.Relative), ct);

        Assert.Contains("aria-label=\"Directory admin\"", home, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/users/{ann}\"", users, StringComparison.Ordinal);
        Assert.Contains("Bob Locked", search, StringComparison.Ordinal);
        Assert.DoesNotContain("Ann Example", search, StringComparison.Ordinal);
        Assert.Contains("ann.example@example.test", details, StringComparison.Ordinal);
        Assert.Contains("Reset password", details, StringComparison.Ordinal);
        Assert.All(portal.Directory.AdminCalls, call => Assert.EndsWith("by jordan.langley", call, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Admins_get_group_and_computer_lists_and_object_pages_with_the_directory_tree_when_browsing()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var groups = await GetAsync("/admin/groups?q=all");
        var computers = await GetAsync("/admin/computers");
        var group = await GetAsync($"/admin/objects/{FakeDirectory.StaffGroupId:D}");
        var ou = await GetAsync($"/admin/objects/{FakeDirectory.StaffOuId:D}");
        var workstation = await GetAsync($"/admin/objects/{FakeDirectory.WorkstationId:D}");
        var dc = await GetAsync($"/admin/objects/{FakeDirectory.DomainControllerId:D}");
        var browse = await GetAsync("/admin/browse");

        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.AllStaffListId:D}\"", groups, StringComparison.Ordinal);
        Assert.Contains("Universal distribution group", groups, StringComparison.Ordinal);
        Assert.DoesNotContain("SHIP Admins", groups, StringComparison.Ordinal);
        Assert.Contains("ws-ann.example.test", computers, StringComparison.Ordinal);
        // The OU tree comes with browsing by location (an OU), not with a group opened on its own.
        Assert.Contains("aria-label=\"Directory tree\"", ou, StringComparison.Ordinal);
        Assert.DoesNotContain("aria-label=\"Directory tree\"", group, StringComparison.Ordinal);
        Assert.Contains("Global security group", group, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.JordanAsTarget.Summary.Id:D}\"", group, StringComparison.Ordinal);
        Assert.Contains("All attributes", group, StringComparison.Ordinal);
        Assert.Contains("Protected from deletion", ou, StringComparison.Ordinal);
        Assert.Contains("Windows 11 Pro", workstation, StringComparison.Ordinal);
        Assert.Contains("Disable", workstation, StringComparison.Ordinal);
        Assert.Contains("critical to the domain", dc, StringComparison.Ordinal);
        Assert.DoesNotContain(">Disable<", dc, StringComparison.Ordinal);
        Assert.Contains("Everything at the top of the domain", browse, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admins_get_new_menus_and_the_new_object_wizard_with_the_container_checked()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy)
        {
            ["AdminTemplates:Templates:0:Name"] = "Staff",
            ["AdminTemplates:Templates:0:DefaultOu"] = "OU=Staff," + FakeDirectory.DomainDn,
        };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var users = await GetAsync("/admin/users");
        var ou = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.StaffOuId:D}"));
        var wizard = WebUtility.HtmlDecode(await GetAsync($"/admin/new/user?in={FakeDirectory.StaffOuId:D}"));
        var nowhere = WebUtility.HtmlDecode(await GetAsync("/admin/new/user"));
        var system = WebUtility.HtmlDecode(await GetAsync($"/admin/new/contact?in={FakeDirectory.SystemContainerId:D}"));
        var unknown = WebUtility.HtmlDecode(await GetAsync("/admin/new/printer"));

        Assert.Contains("href=\"/admin/new/user\"", users, StringComparison.Ordinal);
        Assert.Contains("New object in Staff", ou, StringComparison.Ordinal);
        Assert.Contains("New user", wizard, StringComparison.Ordinal);
        Assert.Contains("example.test/Staff", wizard, StringComparison.Ordinal);
        Assert.Contains("Sign-in name", wizard, StringComparison.Ordinal);
        Assert.Contains("Legacy username (pre-Windows 2000)", wizard, StringComparison.Ordinal);
        Assert.Contains("Template", wizard, StringComparison.Ordinal);
        // Where it goes comes before the details: without a destination there's nothing to type yet, and Next says why.
        Assert.True(wizard.IndexOf("Template", StringComparison.Ordinal) < wizard.IndexOf("Where to create it", StringComparison.Ordinal));
        Assert.Contains("Choose where to create this user first.", nowhere, StringComparison.Ordinal);
        Assert.DoesNotContain("First name", nowhere, StringComparison.Ordinal);
        Assert.Contains("First name", wizard, StringComparison.Ordinal);
        Assert.Contains("system containers", system, StringComparison.Ordinal);
        Assert.Contains("SHIP can't create that", unknown, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.CreateCalls);
    }

    [Fact]
    public async Task Where_groups_computers_and_OUs_are_not_offered_the_console_manages_users_only()
    {
        // As in direct LDAP mode, which can't act as the admin.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);
        var ann = FakeDirectory.Ann.Summary.Id.ToString("D");

        var users = await GetAsync("/admin/users");
        var groupsTab = WebUtility.HtmlDecode(await GetAsync($"/admin/users/{ann}?tab=groups"));
        var attributesTab = await GetAsync($"/admin/users/{ann}?tab=attributes");
        var accountTab = await GetAsync($"/admin/users/{ann}?tab=account");
        var groups = WebUtility.HtmlDecode(await GetAsync("/admin/groups"));

        Assert.Contains($"href=\"/admin/users/{ann}\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/new/user\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/groups\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("Browse the directory", users, StringComparison.Ordinal);
        Assert.Contains("the groups are shown only", groupsTab, StringComparison.Ordinal);
        Assert.DoesNotContain("All attributes", attributesTab, StringComparison.Ordinal);
        Assert.DoesNotContain("Account options", accountTab, StringComparison.Ordinal);
        Assert.Contains("ann.example@example.test", attributesTab, StringComparison.Ordinal);
        Assert.Contains("need the SHIP broker on a domain controller", groups, StringComparison.Ordinal);
        Assert.Empty(portal.Directory.ObjectSearches);
        Assert.Empty(portal.Directory.RequestedAttributes);
    }

    [Fact]
    public async Task Where_the_objects_are_limited_groups_and_the_tree_are_offered_and_the_rest_says_why_not()
    {
        // As with the Linux broker, which works through one service account.
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        portal.Directory.ObjectsLimited = true;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var users = await GetAsync("/admin/users");
        var groups = WebUtility.HtmlDecode(await GetAsync("/admin/groups"));
        var computers = WebUtility.HtmlDecode(await GetAsync("/admin/computers"));

        Assert.Contains("href=\"/admin/groups\"", users, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/new/user\"", users, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/browse\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/computers\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/admin/queries\"", users, StringComparison.Ordinal);
        Assert.DoesNotContain("aren't offered with this directory connection", groups, StringComparison.Ordinal);
        Assert.DoesNotContain("need the SHIP broker on a domain controller", groups, StringComparison.Ordinal);
        Assert.Contains("aren't offered with this directory connection", computers, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Where_the_objects_are_limited_object_pages_show_only_what_works()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.ObjectsAvailable = false;
        portal.Directory.ObjectsLimited = true;
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        async Task<string> GetAsync(string path) => WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri(path, UriKind.Relative), ct));
        const string NotOffered = "aren't offered with this directory connection";

        var ou = await GetAsync($"/admin/objects/{FakeDirectory.GroupsOuId:D}?tab=overview");
        var computer = await GetAsync($"/admin/objects/{FakeDirectory.WorkstationId:D}");
        var delegation = await GetAsync($"/admin/objects/{FakeDirectory.GroupsOuId:D}/delegate");
        var copy = await GetAsync($"/admin/users/{Guid.NewGuid():D}/copy");
        var reports = await GetAsync("/admin/reports");

        Assert.Contains("Overview", ou, StringComparison.Ordinal);
        Assert.Contains("WS-ANN", computer, StringComparison.Ordinal);
        foreach (var page in new[] { ou, computer })
        {
            Assert.DoesNotContain(NotOffered, page, StringComparison.Ordinal);
            Assert.DoesNotContain("Delegate control", page, StringComparison.Ordinal);
            Assert.DoesNotContain("All attributes", page, StringComparison.Ordinal);
            Assert.DoesNotContain("tab=history", page, StringComparison.Ordinal);
            Assert.DoesNotContain("tab=permissions", page, StringComparison.Ordinal);
            Assert.DoesNotContain("tab=laps", page, StringComparison.Ordinal);
            Assert.DoesNotContain("tab=bitlocker", page, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("data-guard=\"admin\"", computer, StringComparison.Ordinal);
        Assert.Contains(NotOffered, delegation, StringComparison.Ordinal);
        Assert.Contains(NotOffered, copy, StringComparison.Ordinal);
        Assert.Contains(NotOffered, reports, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_users_page_shows_their_authenticator_app_and_offers_to_reset_it()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["Authenticator:Enabled"] = "true", ["Authenticator:Storage"] = "DirectoryAttribute" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy);
        portal.Directory.AuthenticatorValues[FakeDirectory.Ann.Summary.Sid] = "JBSWY3DPEHPK3PXP";
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var ann = await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}", UriKind.Relative), ct);
        var bob = await browser.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.LockedBob.Summary.Id:D}", UriKind.Relative), ct);

        Assert.Contains("Authenticator set", ann, StringComparison.Ordinal);
        Assert.Contains("Reset authenticator app", ann, StringComparison.Ordinal);
        Assert.DoesNotContain("JBSWY3DPEHPK3PXP", ann, StringComparison.Ordinal);
        Assert.Contains("No authenticator", bob, StringComparison.Ordinal);
        Assert.DoesNotContain("Reset authenticator app", bob, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_authenticator_the_broker_lost_shows_on_the_users_page_and_a_reset_lets_them_sign_in_again()
    {
        var policy = new Dictionary<string, string?>(AdminPolicy) { ["Authenticator:Enabled"] = "true" };
        await using var portal = await PortalWithBroker.StartAsync(policy: policy, brokerServices: services =>
        {
            services.AddSingleton<IAuthenticatorStore>(new FakeAuthenticatorFiles());
            services.AddSingleton<IAuthenticatorKey>(new FixedAuthenticatorKey(5));
        });
        var ann = FakeDirectory.Ann.Summary;
        portal.Directory.Replace(new DirectoryAccount(ann.Sid, ann.SamAccountName, ann.UserPrincipalName, ann.DisplayName, "CN=Ann Example,CN=Users,DC=example,DC=test", true));
        // The portal saw Ann's authenticator; the broker has nothing for her (its data folder was rebuilt).
        var enrolled = portal.Factory.Services.GetRequiredService<EnrolledAuthenticators>();
        enrolled.Enrolled(ann.Sid, ann.SamAccountName, ann.UserPrincipalName);
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        using var scope = portal.Factory.Services.CreateScope();
        var admin = scope.ServiceProvider.GetRequiredService<AdminClient>();
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var page = new Uri($"/admin/users/{ann.Id:D}", UriKind.Relative);

        var refused = await broker.SignInWithPasswordAsync("ann.example", FakeDirectory.Password, AdminSession, ct);
        var lost = WebUtility.HtmlDecode(await browser.GetStringAsync(page, ct));
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)], "test"));
        var reset = await admin.ResetAuthenticatorAsync(principal, ann.Id, ct);
        var signedIn = await broker.SignInWithPasswordAsync("ann.example", FakeDirectory.Password, AdminSession, ct);
        var after = WebUtility.HtmlDecode(await browser.GetStringAsync(page, ct));

        Assert.Equal(AuthenticatorErrorCodes.Unavailable, refused.ErrorCode);
        Assert.Contains("Authenticator lost: this person can't sign in until you reset it", lost, StringComparison.Ordinal);
        Assert.Contains("Reset authenticator app", lost, StringComparison.Ordinal);
        Assert.NotNull(reset.Value);
        Assert.False(enrolled.Contains(ann.Sid));
        Assert.NotEmpty(signedIn.Value!.Ticket);
        Assert.DoesNotContain("Authenticator lost", after, StringComparison.Ordinal);
        Assert.DoesNotContain("Reset authenticator app", after, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Computer_pages_offer_laps_and_bitlocker_without_ever_rendering_a_secret()
    {
        const string password = "V3ry-Secret-Laps!";
        const string recovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        var log = new FakeAuditLog(TimeProvider.System);
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        var now = DateTimeOffset.UtcNow;
        portal.Directory.SetWindowsLaps(FakeDirectory.WorkstationId, "Administrator", password, now.AddDays(-1), now.AddDays(29));
        portal.Directory.AddBitLockerKey(FakeDirectory.WorkstationId, Guid.Parse("1a2b3c4d-1111-2222-3333-444455556666"), now.AddDays(-30), recovery);
        portal.Directory.SetWindowsLaps(FakeDirectory.DomainControllerId, "Administrator", password, now, now.AddDays(30));
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        Task<string> GetAsync(string path) => browser.GetStringAsync(new Uri(path, UriKind.Relative), ct);

        var laps = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.WorkstationId:D}?tab=laps"));
        var bitLocker = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.WorkstationId:D}?tab=bitlocker"));
        var found = WebUtility.HtmlDecode(await GetAsync("/admin/computers/bitlocker?id=1a2b3c4d"));
        var notAnId = WebUtility.HtmlDecode(await GetAsync("/admin/computers/bitlocker?id=1a2b"));
        var dc = WebUtility.HtmlDecode(await GetAsync($"/admin/objects/{FakeDirectory.DomainControllerId:D}?tab=laps"));
        var computers = await GetAsync("/admin/computers");

        Assert.Contains("Show password", laps, StringComparison.Ordinal);
        Assert.Contains("Expire now", laps, StringComparison.Ordinal);
        Assert.Contains("Windows LAPS", laps, StringComparison.Ordinal);
        Assert.Contains("1A2B3C4D-1111-2222-3333-444455556666", bitLocker, StringComparison.Ordinal);
        Assert.Contains("Show recovery key", bitLocker, StringComparison.Ordinal);
        // Each key ID search is recorded, so opening an address with one only fills it in: the search waits for Find.
        Assert.Contains("Press Find to look up the recovery keys whose ID starts with 1A2B3C4D.", found, StringComparison.Ordinal);
        Assert.Contains("value=\"1a2b3c4d\"", found, StringComparison.Ordinal);
        Assert.DoesNotContain("1A2B3C4D-1111-2222-3333-444455556666", found, StringComparison.Ordinal);
        Assert.DoesNotContain(log.Records, record => record.EventId == 7306);
        Assert.Contains("Enter the first 8 characters of the key ID", notAnId, StringComparison.Ordinal);
        Assert.Contains("never shows LAPS passwords of domain controllers", dc, StringComparison.Ordinal);
        Assert.DoesNotContain("Show password", dc, StringComparison.Ordinal);
        Assert.Contains("href=\"/admin/computers/bitlocker\"", computers, StringComparison.Ordinal);
        Assert.All(new[] { laps, bitLocker, found, dc }, page =>
        {
            Assert.DoesNotContain(password, page, StringComparison.Ordinal);
            Assert.DoesNotContain(recovery, page, StringComparison.Ordinal);
        });
        Assert.DoesNotContain(portal.Directory.RequestedAttributes, name => name is "msLAPS-Password" or "msLAPS-EncryptedPassword" or "ms-Mcs-AdmPwd" or "msFVE-RecoveryPassword");
    }

    [Fact]
    public async Task A_users_account_and_organization_tabs_show_their_settings_manager_and_direct_reports()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.Object(FakeDirectory.LockedBob.Summary.Id).Values["userWorkstations"] = ["WS-BOB,LAB-01"];
        using var browser = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var bob = FakeDirectory.LockedBob.Summary.Id;
        var ann = FakeDirectory.Ann.Summary.Id;

        var account = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{bob:D}?tab=account", UriKind.Relative), ct));
        var organization = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri($"/admin/users/{bob:D}?tab=organization", UriKind.Relative), ct));
        var annOrganization = await browser.GetStringAsync(new Uri($"/admin/users/{ann:D}?tab=organization", UriKind.Relative), ct);

        Assert.Contains("User must change password at next logon", account, StringComparison.Ordinal);
        Assert.Contains("Do not require Kerberos preauthentication", account, StringComparison.Ordinal);
        Assert.Contains("Logon hours", account, StringComparison.Ordinal);
        Assert.Contains("WS-BOB, LAB-01", account, StringComparison.Ordinal);
        Assert.Contains("Support Engineer", organization, StringComparison.Ordinal);
        Assert.Contains("Building 2", organization, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{ann:D}\"", organization, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/users/{bob:D}\"", annOrganization, StringComparison.Ordinal);
        Assert.All(portal.Directory.AdminCalls, call => Assert.EndsWith("by jordan.langley", call, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Users_opened_as_objects_land_on_their_own_page()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = await SignInAsync(portal);
        var ann = FakeDirectory.Ann.Summary.Id;

        using var response = await browser.GetAsync(new Uri($"/admin/objects/{ann:D}?tab=attributes", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal($"http://localhost/admin/users/{ann:D}?tab=attributes", response.Headers.Location?.ToString());
    }

    [Fact]
    public async Task Sign_in_explains_why_an_admin_is_asked_to_sign_in_again()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        var returnUrl = $"/admin/users/{FakeDirectory.Ann.Summary.Id:D}";

        var page = await browser.GetStringAsync(
            new Uri($"/signin?error=admin_reauth_required&returnUrl={Uri.EscapeDataString(returnUrl)}", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("sign in again to continue", page, StringComparison.Ordinal);
        Assert.Contains($"value=\"{returnUrl}\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public void The_rename_dialog_keeps_the_current_upn_suffix_in_its_own_spelling()
    {
        var (suffixes, selected) = Ship.Portal.Components.Admin.RenameDialog.SuffixChoices(["example.test", "corp.example.test"], "EXAMPLE.TEST");
        var (added, picked) = Ship.Portal.Components.Admin.RenameDialog.SuffixChoices(["example.test"], "old.example");

        Assert.Equal(["EXAMPLE.TEST", "corp.example.test"], suffixes);
        Assert.Equal("EXAMPLE.TEST", selected);
        Assert.Equal(["old.example", "example.test"], added);
        Assert.Equal("old.example", picked);
    }

    [Fact]
    public void The_sign_ins_card_says_hidden_for_what_the_policy_hides_and_shows_an_old_lockout_as_history()
    {
        var now = DateTimeOffset.UtcNow;
        var hidden = new AdminSignInActivity(Guid.NewGuid(), null, null, null, [], false, ["lastLogon", "badPasswordTime", "lockoutTime"], 24);
        var shown = hidden with { Hidden = [] };

        Assert.Equal(SignInActivityCard.HiddenByPolicy, SignInActivityCard.NoLastSignIn(hidden, unanswered: 0));
        Assert.Equal("Never, on any domain controller", SignInActivityCard.NoLastSignIn(shown, unanswered: 0));
        Assert.Equal("None on the domain controllers that answered", SignInActivityCard.NoLastSignIn(shown with { MoreDomainControllers = true }, unanswered: 0));
        Assert.True(SignInActivityCard.IsHidden(hidden, "LockoutTime"));
        Assert.Equal(SignInActivityCard.HiddenByPolicy, SignInActivityCard.TimeCell(null, hidden: true, "Never", now));
        Assert.Equal("Never", SignInActivityCard.TimeCell(null, hidden: false, "Never", now));
        Assert.Equal(StatusTone.Neutral, SignInActivityCard.LockoutTone(lockedOut: false));
        Assert.Equal(StatusTone.Error, SignInActivityCard.LockoutTone(lockedOut: true));
    }

    [Fact]
    public void A_lockout_search_that_skipped_dcs_only_speaks_for_the_logs_it_read()
    {
        var report = new AdminLockoutReport(Guid.NewGuid(), 24, DateTimeOffset.UtcNow.AddHours(-24), DateTimeOffset.UtcNow, [], 0,
            [new AdminLockoutLogRead("dc1.example.test", true, 0, false, null)], 0, false, 5000);

        var unreachable = new AdminLockoutLogRead("dc2.example.test", false, 0, false, "It couldn't be reached.");

        Assert.Equal("SHIP found no lockouts or failed sign-ins for this account in the Security log of DC1 in the last 24 hours.", SignInActivityCard.NoSources(report));
        Assert.Equal("SHIP found no lockouts or failed sign-ins for this account in the Security log of DC1 in the last 24 hours.",
            SignInActivityCard.NoSources(report with { Logs = [.. report.Logs, unreachable], MoreDomainControllers = true }));
        Assert.Equal("SHIP found no lockouts or failed sign-ins for this account among the events SHIP read from the Security log of DC1 in the last 24 hours.",
            SignInActivityCard.NoSources(report with { Truncated = true }));
        Assert.StartsWith("SHIP couldn't read any", SignInActivityCard.NoSources(report with { Logs = [unreachable] }), StringComparison.Ordinal);
    }
}
