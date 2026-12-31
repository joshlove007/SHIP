using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.HtmlRendering.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>
/// Renders a page as the interactive circuit does, for pages that load nothing while the server renders a plain GET.
/// </summary>
internal static class InteractiveHtml
{
    /// <summary>Collects what the broker logs. The test broker logs nowhere otherwise, so AddLogging alone isn't enough.</summary>
    public static void CaptureBrokerLogs(this IServiceCollection services, FakeLogCollector logs)
    {
        services.RemoveAll<ILoggerFactory>();
        services.RemoveAll(typeof(ILogger<>));
        services.AddLogging(logging => logging.AddProvider(new FakeLoggerProvider(logs)));
    }

    public static async Task<string> RenderAsync<TPage>(PortalWithBroker portal, string username, string path, Dictionary<string, object?> parameters)
        where TPage : IComponent
    {
        await using var scope = portal.Factory.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var signIn = (await services.GetRequiredService<BrokerClient>()
            .SignInWithPasswordAsync(username, FakeDirectory.Password, TestBroker.PortalSession, TestContext.Current.CancellationToken)).Value!;
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, signIn.Ticket), new Claim(ShipClaims.PortalSession, TestBroker.PortalSession), new Claim(ClaimTypes.Name, username)],
            "test"));
        ((IHostEnvironmentNavigationManager)services.GetRequiredService<NavigationManager>()).Initialize("http://localhost/", "http://localhost" + path);
        ((IHostEnvironmentAuthenticationStateProvider)services.GetRequiredService<AuthenticationStateProvider>())
            .SetAuthenticationState(Task.FromResult(new AuthenticationState(user)));

        await using var renderer = new Renderer(services, services.GetRequiredService<ILoggerFactory>());
        var html = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var page = renderer.BeginRenderingComponent(typeof(TPage), ParameterView.FromDictionary(parameters));
            await page.QuiescenceTask;
            return page.ToHtmlString();
        });
        return WebUtility.HtmlDecode(html);
    }

    private sealed class Renderer(IServiceProvider services, ILoggerFactory loggers) : StaticHtmlRenderer(services, loggers)
    {
        protected override RendererInfo RendererInfo { get; } = new("Server", isInteractive: true);
    }
}
