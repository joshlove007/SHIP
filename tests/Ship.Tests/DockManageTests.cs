using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Ship.Core.Dock;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Admin;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>Dock 1.4: the manifest's manage links (§11.5) and the admin.group surface (§8.3).</summary>
public class DockManageTests
{
    private static readonly Dictionary<string, string?> Policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static readonly CancellationToken Ct = TestContext.Current.CancellationToken;

    [Fact]
    public async Task Every_manage_link_opens_its_page_for_an_admin_and_changes_nothing()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var manage = DockEndpoints.BuildManifest("SHIP")["manage"]!.AsObject();
        var ids = new Dictionary<string, Guid>
        {
            [DockProtocol.ManageNames.User] = FakeDirectory.Ann.Summary.Id,
            [DockProtocol.ManageNames.Group] = FakeDirectory.StaffGroupId,
        };

        foreach (var (name, template) in manage)
        {
            var path = template!.GetValue<string>();
            // A24: one {id} for an object, none otherwise, and never a fragment.
            Assert.Equal(ids.ContainsKey(name) ? 2 : 1, path.Split(DockProtocol.ManageNames.IdPlaceholder).Length);
            Assert.DoesNotContain('#', path);
            if (ids.TryGetValue(name, out var id))
            {
                path = path.Replace(DockProtocol.ManageNames.IdPlaceholder, id.ToString("D"), StringComparison.Ordinal);
            }

            using var response = await browser.GetAsync(new Uri(path, UriKind.Relative), Ct);
            Assert.True(response.StatusCode == HttpStatusCode.OK, $"{name}: {response.StatusCode}");
        }

        Assert.DoesNotContain(portal.Directory.AdminCalls, call => call.StartsWith("modify ", StringComparison.Ordinal));
        Assert.Empty(portal.Directory.CreateCalls);
        Assert.Empty(portal.Directory.LifecycleCalls);
    }

    [Fact]
    public async Task The_group_surface_shows_a_group_and_links_to_its_page_and_nothing_for_anything_else()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy);

        var staff = await RenderAsync(portal, FakeDirectory.StaffGroupId);
        var domainAdmins = await RenderAsync(portal, FakeDirectory.DomainAdminsGroupId);
        var computer = await RenderAsync(portal, FakeDirectory.WorkstationId);
        var missing = await RenderAsync(portal, Guid.NewGuid());
        // Listed only in DirectLdap:ProtectedGroups on the Linux broker: no adminCount, but its members stay.
        portal.Directory.LockedGroups.Add(FakeDirectory.StaffGroupId);
        var locked = await RenderAsync(portal, FakeDirectory.StaffGroupId);

        Assert.Contains("Staff", staff, StringComparison.Ordinal);
        Assert.Contains("Direct members", staff, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.StaffGroupId:D}?tab=members\"", staff, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.StaffGroupId:D}\"", staff, StringComparison.Ordinal);
        Assert.Contains("This is a protected group", domainAdmins, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.DomainAdminsGroupId:D}\"", domainAdmins, StringComparison.Ordinal);
        Assert.DoesNotContain("tab=members", domainAdmins, StringComparison.Ordinal);
        Assert.Contains("This is a protected group", locked, StringComparison.Ordinal);
        Assert.DoesNotContain("tab=members", locked, StringComparison.Ordinal);
        Assert.Contains($"href=\"/admin/objects/{FakeDirectory.StaffGroupId:D}\"", locked, StringComparison.Ordinal);
        foreach (var other in new[] { computer, missing })
        {
            Assert.Contains("Not available here.", other, StringComparison.Ordinal);
            Assert.DoesNotContain("WS-ANN", other, StringComparison.Ordinal);
            Assert.DoesNotContain("href=", other, StringComparison.Ordinal);
        }
    }

    // The surface's content, as jordan.langley, without the page around it (which waits for a host's welcome).
    private static async Task<string> RenderAsync(PortalWithBroker portal, Guid id)
    {
        await using var scope = portal.Factory.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var signIn = (await services.GetRequiredService<BrokerClient>()
            .SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession, Ct)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession)], "test"));
        ((IHostEnvironmentNavigationManager)services.GetRequiredService<NavigationManager>()).Initialize("http://localhost/", "http://localhost/dock/surface/admin-group");

        await using var renderer = new HtmlRenderer(services, services.GetRequiredService<ILoggerFactory>());
        var html = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            RenderFragment surface = builder =>
            {
                builder.OpenComponent<AdminGroupSurface>(0);
                builder.AddAttribute(1, nameof(AdminGroupSurface.Id), id);
                builder.CloseComponent();
            };
            var page = await renderer.RenderComponentAsync<CascadingValue<Task<AuthenticationState>>>(ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                ["Value"] = Task.FromResult(new AuthenticationState(user)),
                ["ChildContent"] = surface,
            }));
            return page.ToHtmlString();
        });
        return WebUtility.HtmlDecode(html);
    }
}
