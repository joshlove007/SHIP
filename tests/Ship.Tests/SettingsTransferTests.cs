using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Settings;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>Settings as a file: export without secrets, and what importing one would change.</summary>
public class SettingsTransferTests
{
    private static readonly Dictionary<string, string?> Policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Mail:Host"] = "smtp.example.test",
    };

    private static SettingsOverview Overview(params SettingsSection[] sections) => new([], sections, null, null);

    private static SettingsSection Section(string key, params SettingField[] fields) => new(key, key + " title", null, 1, "v1", fields, []);

    private static SettingField Field(string key, object? value, SettingKind kind = SettingKind.Text) => new()
    {
        Key = key,
        Label = key + " label",
        Kind = kind,
        Value = value is null ? null : System.Text.Json.JsonSerializer.SerializeToElement(value),
    };

    private static ReadOnlyMemory<byte> File(string sections) =>
        Encoding.UTF8.GetBytes($$"""{ "format": "ship-settings", "version": 1, "sections": {{sections}} }""");

    [Fact]
    public void An_exported_file_has_no_secrets_and_changes_nothing_on_the_same_broker()
    {
        var overview = Overview(
            Section("Mail", Field("Server", "smtp.example.test"), Field("Password", "never", SettingKind.Secret)),
            Section("Admin", Field("Group", "IT")) with { Problem = "can't be read" });

        var file = SettingsTransfer.Export(overview, DateTimeOffset.UnixEpoch);
        var (preview, problem) = SettingsTransfer.Compare(file, overview);

        var text = Encoding.UTF8.GetString(file);
        Assert.DoesNotContain("never", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Admin", text, StringComparison.Ordinal);
        Assert.Null(problem);
        Assert.Empty(preview!.Changes);
    }

    [Fact]
    public void Only_differences_are_offered_with_the_current_version_and_the_admin_section_is_saved_last()
    {
        var overview = Overview(
            Section("Admin", Field("Group", "IT")),
            Section("Mail", Field("Server", "old.example.test"), Field("Port", 25, SettingKind.WholeNumber), Field("Password", null, SettingKind.Secret)));

        var (preview, problem) = SettingsTransfer.Compare(
            File("""{ "Admin": { "Group": "Others" }, "Mail": { "Server": "new.example.test", "Port": 25, "Password": "x", "Colour": "blue" }, "Nope": {} }"""), overview);

        Assert.Null(problem);
        Assert.Equal(["Admin.Group", "Mail.Server"], preview!.Changes.Select(change => change.Id));
        Assert.All(preview.Changes, change => Assert.Equal("v1", change.Version));
        Assert.Equal(["Mail", "Admin"], SettingsTransfer.InSaveOrder(preview.Changes).Select(group => group.Key));
        // The secret, the setting this broker doesn't have, and the section it doesn't have.
        Assert.Equal(3, preview.Notes.Count);
    }

    private static object App(string id, string? hash, bool feed = false, bool alive = false) =>
        new { ClientId = id, ClientSecretHash = hash, DirectoryFeed = feed, SessionActivity = alive };

    [Fact]
    public void Client_secrets_stay_where_they_are_and_an_app_without_one_is_flagged()
    {
        var hash = new string('a', 64);
        var there = Overview(Section("OidcClients", Field("Clients", new[] { App("kept", hash), App("feed", hash, feed: true), App("alive", hash, alive: true) }, SettingKind.GroupList)));
        var file = SettingsTransfer.Export(there, DateTimeOffset.UnixEpoch);
        Assert.DoesNotContain(hash, Encoding.UTF8.GetString(file), StringComparison.Ordinal);

        // Back where it came from: nothing to do.
        Assert.Empty(SettingsTransfer.Compare(file, there).Preview!.Changes);

        // A new SHIP: the apps come over without secrets, the feed and keeping sign-ins alive off, and each is named.
        var (preview, _) = SettingsTransfer.Compare(file, Overview(Section("OidcClients", Field("Clients", Array.Empty<object>(), SettingKind.GroupList))));
        var apps = Assert.Single(preview!.Changes).Value!.AsArray();
        Assert.All(apps, app => Assert.Null(app!["ClientSecretHash"]));
        Assert.All(apps, app => Assert.False(app!["DirectoryFeed"]!.GetValue<bool>()));
        Assert.All(apps, app => Assert.False(app!["SessionActivity"]!.GetValue<bool>()));
        Assert.DoesNotContain("HadSecret", preview.Changes[0].Value!.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal(3, preview.Notes.Count(note => note.Contains("new secret needed", StringComparison.Ordinal)));
        Assert.Contains(preview.Notes, note => note.StartsWith("alive:", StringComparison.Ordinal) && note.Contains("Keep SHIP sign-ins alive", StringComparison.Ordinal));

        // A hash written into the file by hand is dropped, not offered.
        var (planted, _) = SettingsTransfer.Compare(
            File($$"""{ "OidcClients": { "Clients": [ { "ClientId": "kept", "ClientSecretHash": "{{new string('b', 64)}}", "DirectoryFeed": false } ] } }"""), there);
        Assert.Equal(hash, planted!.Changes[0].Value![0]!["ClientSecretHash"]!.GetValue<string>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Nothing_is_saved_unless_every_section_can_be(bool recent)
    {
        var now = DateTimeOffset.UtcNow;
        var saves = new List<string>();
        SettingsTransferChange Change(string section) => new(section, section, "v1", "S", "S", "a", "b", null, "b");

        var done = await SettingsTransfer.ApplyAsync(
            [Change("Queries"), Change("Mail")],
            // Mail always asks for a newer sign-in than the routine section does.
            section => Task.FromResult(new BrokerResult<SettingsOverview>(
                new SettingsOverview([], [], null, section == "Mail" && !recent ? now.AddMinutes(-1) : now.AddMinutes(30)), null, null)),
            (section, _, _, imported) =>
            {
                Assert.True(imported);
                saves.Add(section);
                return Task.FromResult(new BrokerResult<SettingsUpdateResult>(new SettingsUpdateResult(Section(section), []), null, null));
            },
            TimeProvider.System,
            () => true);

        Assert.Equal(recent ? ["Queries", "Mail"] : [], saves);
        Assert.Equal(recent ? null : AdminErrorCodes.ReauthenticationRequired, done.Stop);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{ "format": "other", "version": 1, "sections": {} }""")]
    [InlineData("""{ "format": 5, "version": 1, "sections": {} }""")]
    [InlineData("""{ "format": "ship-settings", "version": 2, "sections": {} }""")]
    [InlineData("""{ "format": "ship-settings", "version": "1", "sections": {} }""")]
    [InlineData("""{ "format": "ship-settings", "version": 1, "sections": [] }""")]
    [InlineData("""{ "format": "ship-settings", "version": 1, "sections": { "Mail": {}, "Mail": {} } }""")]
    [InlineData("""{ "format": "ship-settings", "version": 1, "sections": { "Mail": { "Server": 1, "Server": 2 } } }""")]
    public void Anything_else_is_refused(string text)
    {
        var (preview, problem) = SettingsTransfer.Compare(Encoding.UTF8.GetBytes(text), Overview(Section("Mail", Field("Server", "a"))));

        Assert.Null(preview);
        Assert.NotNull(problem);
    }

    [Fact]
    public async Task An_admin_downloads_the_settings_and_others_get_nothing()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        portal.Directory.Add("1700", "sam.someone", null);
        using var other = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(other, "sam.someone", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;

        using var download = await PortalWithBroker.PostDownloadAsync(browser, SettingsTransferEndpoints.ExportPath);
        using var refused = await PortalWithBroker.PostDownloadAsync(other, SettingsTransferEndpoints.ExportPath);
        using var forged = await PortalWithBroker.PostDownloadAsync(browser, SettingsTransferEndpoints.ExportPath, token: string.Empty);
        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/transfer", UriKind.Relative), ct));

        Assert.Equal(HttpStatusCode.OK, download.StatusCode);
        var file = JsonNode.Parse(await download.Content.ReadAsStringAsync(ct))!;
        Assert.Equal("smtp.example.test", file["sections"]!["Mail"]!["Host"]!.GetValue<string>());
        Assert.Null(file["sections"]!["Mail"]!["Password"]);
        Assert.Equal((HttpStatusCode.Forbidden, HttpStatusCode.BadRequest), (refused.StatusCode, forged.StatusCode));
        Assert.Contains("Download settings", page, StringComparison.Ordinal);
    }
}
