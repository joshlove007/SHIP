using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Dock;

/// <summary><see cref="DockOperations.GetHosts"/>: the paired home portals, for the portal's CSP and its framed pages.</summary>
public sealed class DockHostsOperation(IOptionsMonitor<DockPolicy> policy) : IBrokerOperation
{
    public string Name => DockOperations.GetHosts;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        // A section that can't be used pairs nothing: framing only ever gets narrower, and nothing else depends on it.
        var hosts = policy.CurrentOrNull()?.Hosts ?? [];
        return Task.FromResult(BrokerResponse.Ok(request.Id, new DockHostsResult(
        [
            .. hosts.Where(host => host is not null).Select(host => new DockHostGrant(
                host.Origin,
                host.Name ?? string.Empty,
                host.Capabilities,
                host.Search == DockSearchScope.PagesAndDirectory,
                host.AllowConsole,
                host.AccountPages) { Surfaces = host.Surfaces, FullApp = host.FullApp, SecurityPhrase = host.FullApp ? host.SecurityPhrase : null, OpenInside = host.OpenInside, Tab = host.Tab }),
        ])));
    }
}

internal static class DockServices
{
    /// <summary>The home portals SHIP may be docked into. The portal does the framing.</summary>
    public static IServiceCollection AddDock(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<DockPolicy>(policy, DockPolicy.SectionName);
        services.AddSingleton<IBrokerOperation, DockHostsOperation>();
        services.AddSingleton<IBrokerOperation, DockStatusOperation>();
        services.AddSingleton<Settings.ISettingsUpgrade, DockFullAppUpgrade>();
        services.AddSingleton<Settings.ISettingsCheck, DockSecurityPhraseCheck>();
        return services;
    }
}
