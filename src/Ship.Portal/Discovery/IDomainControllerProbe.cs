using System.Net;

namespace Ship.Portal.Discovery;

/// <summary>The network side of finding domain controllers, so the rules around it can be tested without a network.</summary>
internal interface IDomainControllerProbe
{
    /// <summary>The SRV targets (host names) for <paramref name="name"/>, such as <c>_ldap._tcp.dc._msdcs.example.local</c>.</summary>
    Task<IReadOnlyList<string>> ResolveSrvAsync(string name, CancellationToken cancellationToken);

    /// <summary>The IPv4 addresses of a host name.</summary>
    Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken);

    /// <summary>Whether something accepts a TCP connection on <paramref name="port"/> within <paramref name="timeout"/>.</summary>
    Task<bool> IsOpenAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>The rootDSE read anonymously over LDAP (port 389), or null when nothing answers as a directory.</summary>
    Task<RootDse?> ReadRootDseAsync(IPAddress address, CancellationToken cancellationToken);

    /// <summary>
    /// The DNS domains this container belongs to: resolv.conf's search and domain lines, its own FQDN's domain. The FQDN is a
    /// DNS lookup, so this is bounded by <paramref name="cancellationToken"/> (and a short timeout of its own).
    /// </summary>
    Task<IReadOnlyList<string>> LocalDomainsAsync(CancellationToken cancellationToken);
}