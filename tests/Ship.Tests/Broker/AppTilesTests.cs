using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Core.AppTiles;

namespace Ship.Tests.Broker;

public class AppTilesTests
{
    private const string Family = "Family";
    private const string Parents = "Parents";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["AppTiles:Tiles:0:Name"] = "Jellyfin",
        ["AppTiles:Tiles:0:Url"] = "https://jellyfin.example.com",
        ["AppTiles:Tiles:0:Category"] = "Media",
        ["AppTiles:Tiles:0:Icon"] = "builtin:movie",
        ["AppTiles:Tiles:0:UsesPassword"] = "true",
        ["AppTiles:Tiles:1:Name"] = "Vaultwarden",
        ["AppTiles:Tiles:1:Url"] = "https://vault.example.com",
        ["AppTiles:Tiles:1:Groups:0"] = Family,
        ["AppTiles:Tiles:2:Name"] = "Router",
        ["AppTiles:Tiles:2:Url"] = "https://router.example.com",
        ["AppTiles:Tiles:2:Groups:0"] = Parents,
        ["AppTiles:Tiles:2:UsesPassword"] = "true",
    };

    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private async Task<BrokerResponse> MineAsync() => await Broker.SendAsync(_time, AppTileOperations.Mine, await Broker.SignInAsync(_time));

    private async Task<List<string>> NamesAsync()
    {
        var response = await MineAsync();
        Assert.True(response.Success, response.ErrorMessage);
        return [.. response.PayloadAs<AppTileList>()!.Tiles.Select(tile => tile.Name)];
    }

    private Task<BrokerResponse> ChangePasswordAsync() =>
        Broker.SendAsync(_time, BrokerOperations.ChangePassword, new PasswordChangeRequest("jordan.langley", FakeDirectory.Password, "Brand-New-Pass-1"));

    [Fact]
    public async Task Tiles_without_groups_are_for_everyone_and_the_others_only_for_members()
    {
        Assert.Equal(["Jellyfin"], await NamesAsync());

        _directory.GroupMembers[Family] = [FakeDirectory.Jordan.Sid];
        Assert.Equal(["Jellyfin", "Vaultwarden"], await NamesAsync());

        var tile = (await MineAsync()).PayloadAs<AppTileList>()!.Tiles[0];
        Assert.Equal(new AppTileView("Jellyfin", "https://jellyfin.example.com/", null, "Media", "builtin:movie", true), tile);
    }

    [Fact]
    public async Task A_group_that_cant_be_found_or_checked_hides_its_tiles()
    {
        // Not a group the fake knows: like a typo in Settings.
        _policy["AppTiles:Tiles:1:Groups:0"] = "Famly";
        Assert.Equal(["Jellyfin"], await NamesAsync());

        _directory.GroupMembers[Parents] = [FakeDirectory.Jordan.Sid];
        var session = await Broker.SignInAsync(_time);
        _directory.BeforeMembershipCheck = () => throw new InvalidOperationException("the DC went away");
        var response = await Broker.SendAsync(_time, AppTileOperations.Mine, session);
        Assert.Equal(["Jellyfin"], response.PayloadAs<AppTileList>()!.Tiles.Select(tile => tile.Name));
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 8201);
    }

    [Fact]
    public async Task Each_group_is_checked_once_per_request()
    {
        _policy["AppTiles:Tiles:2:Groups:0"] = Family;
        var checks = 0;
        _directory.BeforeMembershipCheck = () =>
        {
            checks++;
            return Task.CompletedTask;
        };
        var session = await Broker.SignInAsync(_time);
        checks = 0;

        await Broker.SendAsync(_time, AppTileOperations.Mine, session);

        Assert.Equal(1, checks);
    }

    [Fact]
    public async Task An_admin_sees_the_tiles_another_person_would_and_nobody_else_can_ask()
    {
        _policy["Admin:Group"] = FakeDirectory.AdminGroup;
        _directory.GroupMembers[Family] = [FakeDirectory.Ann.Summary.Sid];
        var session = await Broker.SignInAsync(_time);
        Task<BrokerResponse> OfAnnAsync() =>
            Broker.SendAsync(_time, AppTileOperations.OfUser, new AdminUserRequest(session, FakeDirectory.Ann.Summary.Id.ToString("D")));

        var response = await OfAnnAsync();
        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(["Jellyfin", "Vaultwarden"], response.PayloadAs<AppTileList>()!.Tiles.Select(tile => tile.Name));

        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        Assert.Equal(AdminErrorCodes.NotAdmin, (await OfAnnAsync()).ErrorCode);
    }

    [Fact]
    public async Task Only_a_signed_in_user_gets_tiles()
    {
        var forged = new SessionRequest("t1.forged.ticket", TestBroker.PortalSession);

        Assert.Equal(BrokerErrorCodes.InvalidSession, (await Broker.SendAsync(_time, AppTileOperations.Mine, forged)).ErrorCode);
    }

    [Fact]
    public async Task Plain_http_needs_the_home_network_setting_and_a_home_address()
    {
        _policy["AppTiles:Tiles:0:Url"] = "http://192.168.1.20:8096";

        // A section that breaks its rules shows no tiles, and Home carries on.
        var refused = await MineAsync();
        Assert.Equal(AppTileErrorCodes.Unavailable, refused.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 8200);

        _broker = null;
        _policy["AppTiles:AllowPrivateNetwork"] = "true";
        var tile = (await MineAsync()).PayloadAs<AppTileList>()!.Tiles[0];
        Assert.Equal("http://192.168.1.20:8096/", tile.Url);
    }

    [Theory]
    [InlineData("https://jellyfin.example.com", true, null)]
    [InlineData("https://jellyfin.example.com/web/#/home", false, null)]
    [InlineData("http://192.168.1.20:8096", true, null)]
    [InlineData("http://nas.local:5000", true, null)]
    [InlineData("http://jellyfin:8096", true, null)]
    [InlineData("http://[fd00::20]/", true, null)]
    [InlineData("http://100.101.102.103", true, null)]
    [InlineData("http://192.168.1.20:8096", false, "Turn on")]
    [InlineData("http://jellyfin.example.com", true, "Use an https address")]
    [InlineData("http://8.8.8.8", true, "Use an https address")]
    [InlineData("http://127.0.0.1", true, "device the link is opened on")]
    [InlineData("http://localhost:8096", true, "device the link is opened on")]
    [InlineData("https://localhost", true, "device the link is opened on")]
    [InlineData("https://LocalHost.:8443/", true, "device the link is opened on")]
    [InlineData("https://app.localhost/", true, "device the link is opened on")]
    [InlineData("https://127.0.0.1/", true, "device the link is opened on")]
    [InlineData("https://127.1/", true, "device the link is opened on")]
    [InlineData("https://[::1]/", true, "device the link is opened on")]
    [InlineData("https://[::ffff:127.0.0.1]/", true, "device the link is opened on")]
    [InlineData("http://169.254.169.254", true, "Use an https address")]
    [InlineData("javascript:alert(1)", true, "Enter the app's address")]
    [InlineData("data:text/html,hi", true, "Enter the app's address")]
    [InlineData("//evil.example.com", true, "Enter the app's address")]
    [InlineData("https://good.example.com@evil.example.com/", true, "Enter the app's address")]
    [InlineData("https://user:pass@jellyfin.example.com/", true, "Enter the app's address")]
    [InlineData("https:/\\evil.example.com", true, "Enter the app's address")]
    [InlineData("https://jelly fin.example.com", true, "Enter the app's address")]
    [InlineData("https://jellyfin.example.com/\tpath", true, "Enter the app's address")]
    [InlineData("ftp://files.example.com", true, "Enter the app's address")]
    [InlineData("https://[::1%11]/", true, "Enter the app's address")]
    [InlineData("https://jelly\u200Dfin.example.com", true, "Enter the app's address")]
    public void Tile_links_are_https_or_plain_http_on_the_home_network_only(string url, bool allowPrivateNetwork, string? problem)
    {
        var found = AppTileUrl.Problem(url, allowPrivateNetwork);

        if (problem is null)
        {
            Assert.Null(found);
            Assert.StartsWith(new Uri(url).Scheme + "://", AppTileUrl.ForBrowser(url, allowPrivateNetwork), StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains(problem, found, StringComparison.Ordinal);
            Assert.Null(AppTileUrl.ForBrowser(url, allowPrivateNetwork));
        }
    }

    [Fact]
    public async Task A_password_change_lists_the_apps_that_use_the_password_and_the_user_may_see()
    {
        _policy["AppTiles:Tiles:3:Name"] = "Wi-Fi";
        _policy["AppTiles:Tiles:3:Url"] = "https://wifi.example.com";
        _policy["AppTiles:Tiles:3:UsesPassword"] = "true";

        var changed = await ChangePasswordAsync();

        Assert.True(changed.Success, changed.ErrorMessage);
        // Router uses the password too, but it's only for Parents.
        Assert.Equal(["Jellyfin", "Wi-Fi"], changed.PayloadAs<PasswordChangeResult>()!.PasswordApps);
    }

    [Fact]
    public async Task The_password_change_succeeds_even_when_its_apps_cant_be_worked_out()
    {
        _policy["AppTiles:Tiles:0:Groups:0"] = Family;
        _directory.BeforeMembershipCheck = () => throw new InvalidOperationException("the DC went away");

        var changed = await ChangePasswordAsync();

        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Empty(changed.PayloadAs<PasswordChangeResult>()!.PasswordApps!);
    }

    [Fact]
    public async Task A_broken_app_tiles_section_never_stops_a_password_change()
    {
        _policy["AppTiles:Tiles:0:Url"] = "http://jellyfin.example.com";

        var changed = await ChangePasswordAsync();

        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Empty(changed.PayloadAs<PasswordChangeResult>()!.PasswordApps!);
    }

    [Fact]
    public async Task A_slow_membership_check_holds_the_password_change_up_for_at_most_its_budget()
    {
        _policy["AppTiles:Tiles:0:Groups:0"] = Family;
        var never = new TaskCompletionSource();
        _directory.BeforeMembershipCheck = () => never.Task;

        var change = ChangePasswordAsync();
        await TestBroker.AdvanceUntilDoneAsync(_time, TimeSpan.FromSeconds(10), change);

        Assert.True((await change).Success);
        Assert.Empty((await change).PayloadAs<PasswordChangeResult>()!.PasswordApps!);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 8202);
    }

    [Fact]
    public async Task A_slow_membership_check_stops_checking_once_the_password_change_answered()
    {
        _policy["AppTiles:Tiles:3:Name"] = "Wi-Fi";
        _policy["AppTiles:Tiles:3:Url"] = "https://wifi.example.com";
        _policy["AppTiles:Tiles:3:Groups:0"] = Family;
        _policy["AppTiles:Tiles:3:UsesPassword"] = "true";
        var slow = new TaskCompletionSource();
        var checks = 0;
        _directory.BeforeMembershipCheck = () => Interlocked.Increment(ref checks) == 1 ? slow.Task : Task.CompletedTask;

        var change = ChangePasswordAsync();
        await TestBroker.AdvanceUntilDoneAsync(_time, TimeSpan.FromSeconds(10), change);
        Assert.True((await change).Success);

        // The directory answers Parents late; Family must never be asked after the answer went out.
        slow.SetResult();
        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.Equal(1, Volatile.Read(ref checks));
    }
}
