using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Mail;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class PwmImportPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal)
    {
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        return browser;
    }

    private static async Task<HttpResponseMessage> UploadAsync(HttpClient browser, byte[] file, bool withToken = true)
    {
        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative));
        using var form = new MultipartFormDataContent();
        if (withToken)
        {
            form.Add(new StringContent(PortalWithBroker.AntiforgeryToken(page)), "__RequestVerificationToken");
        }

        var content = new ByteArrayContent(file);
        content.Headers.ContentType = new MediaTypeHeaderValue("text/xml");
        form.Add(content, PwmImportEndpoints.FileField, "PwmConfiguration.xml");
        return await browser.PostAsync(new Uri(PwmImportEndpoints.UploadPath, UriKind.Relative), form);
    }

    private static async Task<string> IdAsync(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

    /// <summary>A signed-in admin as the portal's components see them, for calling <see cref="PwmImportService"/> directly.</summary>
    private static async Task<ClaimsPrincipal> AdminAsync(PortalWithBroker portal)
    {
        var session = "pwm-import-test-session-" + Guid.NewGuid().ToString("N");
        var signIn = await portal.Factory.Services.GetRequiredService<BrokerClient>()
            .SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, session, TestContext.Current.CancellationToken);
        return new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, signIn.Value!.Ticket), new Claim(ShipClaims.PortalSession, session), new Claim(ClaimTypes.Name, "jordan.langley")], "test"));
    }

    [Fact]
    public async Task An_admin_uploads_the_file_and_sees_the_preview_only_in_their_own_session()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var admin = await SignInAsync(portal);
        using var otherSession = await SignInAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        using var upload = await UploadAsync(admin, PwmImportTests.Sample());
        Assert.Equal(HttpStatusCode.OK, upload.StatusCode);
        var id = await IdAsync(upload);
        var page = WebUtility.HtmlDecode(await admin.GetStringAsync(new Uri($"/settings/import?preview={id}", UriKind.Relative), ct));
        var elsewhere = WebUtility.HtmlDecode(await otherSession.GetStringAsync(new Uri($"/settings/import?preview={id}", UriKind.Relative), ct));

        Assert.Contains("What SHIP would change", page, StringComparison.Ordinal);
        Assert.Contains("From PWM 2.0.6.", page, StringComparison.Ordinal);
        Assert.Contains("mail.example", page, StringComparison.Ordinal);
        Assert.Contains("Example Family Passwords", page, StringComparison.Ordinal);
        Assert.Contains("Enter the SMTP password again", page, StringComparison.Ordinal);
        Assert.Contains("SMTP password", page, StringComparison.Ordinal);
        Assert.Contains("Import from PWM", page, StringComparison.Ordinal);
        Assert.DoesNotContain("ENC-PW", page, StringComparison.Ordinal);
        Assert.DoesNotContain("What SHIP would change", elsewhere, StringComparison.Ordinal);
        Assert.Contains("This preview has expired", elsewhere, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Uploads_from_non_admins_without_a_token_or_of_other_files_are_refused()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var admin = await SignInAsync(portal);
        using var anonymous = portal.CreateBrowser();

        using var noToken = await UploadAsync(admin, PwmImportTests.Sample(), withToken: false);
        using var notPwm = await UploadAsync(admin, "<html><body>hello</body></html>"u8.ToArray());
        using var signedOut = await UploadAsync(anonymous, PwmImportTests.Sample());
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        using var notAdmin = await UploadAsync(admin, PwmImportTests.Sample());

        Assert.Equal(HttpStatusCode.BadRequest, noToken.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, notPwm.StatusCode);
        Assert.Contains("isn't a PWM configuration file", await notPwm.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Unauthorized, signedOut.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, notAdmin.StatusCode);
    }

    [Fact]
    public async Task Importing_saves_the_picked_settings_on_the_broker_and_the_portal_look()
    {
        var password = new FakeMailPasswordStore();
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: services => services.AddMailPasswordStore(password));
        using var scope = portal.Factory.Services.CreateScope();
        var import = scope.ServiceProvider.GetRequiredService<PwmImportService>();
        var user = await AdminAsync(portal);
        var ct = TestContext.Current.CancellationToken;

        var id = (await import.ReadAsync(user, PwmImportTests.Sample(), ct)).Value!;
        var preview = import.Find(user, id)!;
        var picked = preview.Changes.Where(change => change.Recommended).Select(change => change.Id).ToList();
        var outcome = await import.ApplyAsync(user, id, picked, "Smtp-Secret-From-The-Admin", ct);

        Assert.Null(outcome.ErrorCode);
        Assert.All(outcome.Sections, section => Assert.True(section.Saved, $"{section.Title}: {string.Join(" ", section.Problems)}"));
        Assert.Contains(outcome.Sections, section => section.Title == "General");
        Assert.Equal("Example Family Passwords", portal.Factory.Services.GetRequiredService<BrandingStore>().Current.SiteName);
        Assert.Equal("#1f4e79", portal.Factory.Services.GetRequiredService<BrandingStore>().Current.AccentColor);
        var mail = (await scope.ServiceProvider.GetRequiredService<SettingsClient>().GetAsync(user, "Mail", ct)).Value!.Details[0];
        Assert.Equal("mail.example", mail.Fields.Single(field => field.Key == "Host").Value!.Value.GetString());
        Assert.Equal("Smtp-Secret-From-The-Admin", password.Password);
        Assert.All(import.Find(user, id)!.Changes.Where(change => picked.Contains(change.Id)), change => Assert.True(change.Unchanged));
    }

    [Fact]
    public async Task A_section_changed_after_the_file_was_read_is_not_overwritten()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var scope = portal.Factory.Services.CreateScope();
        var import = scope.ServiceProvider.GetRequiredService<PwmImportService>();
        var settings = scope.ServiceProvider.GetRequiredService<SettingsClient>();
        var user = await AdminAsync(portal);
        var ct = TestContext.Current.CancellationToken;
        var id = (await import.ReadAsync(user, PwmImportTests.Sample(), ct)).Value!;
        var mail = (await settings.GetAsync(user, "Mail", ct)).Value!.Details[0];
        Assert.True((await settings.UpdateAsync(user, "Mail", mail.Version, JsonSerializer.SerializeToElement(new { Host = "smtp.changed.test" }), [], ct)).Value!.Saved);
        portal.Factory.Services.GetRequiredService<BrandingStore>().Save("Changed meanwhile", null, null);

        var outcome = await import.ApplyAsync(user, id, [.. import.Find(user, id)!.Changes.Where(change => change.Recommended).Select(change => change.Id)], null, ct);

        Assert.Contains("changed after the file was read", Assert.Single(outcome.Sections, section => section.Title == "Mail").Problems[0], StringComparison.Ordinal);
        Assert.False(Assert.Single(outcome.Sections, section => section.Title == "General").Saved);
        Assert.True(Assert.Single(outcome.Sections, section => section.Title == "Security questions").Saved);
        Assert.Equal("smtp.changed.test", (await settings.GetAsync(user, "Mail", ct)).Value!.Details[0].Fields.Single(field => field.Key == "Host").Value!.Value.GetString());
        Assert.Equal("Changed meanwhile", portal.Factory.Services.GetRequiredService<BrandingStore>().Current.SiteName);
    }
}
