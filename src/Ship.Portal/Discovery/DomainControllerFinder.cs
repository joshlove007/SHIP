using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Ship.Core.Network;
using Ship.Portal.Broker;

namespace Ship.Portal.Discovery;

/// <summary>What <see cref="DomainControllerFinder.FindAsync"/> found, or why it didn't look.</summary>
/// <param name="Scanned">Whether the browser's own /24 was scanned (only for a private address SHIP vouches for).</param>
/// <param name="Domains">The domains asked about in DNS.</param>
public sealed record DomainControllerSearch(IReadOnlyList<DomainControllerCandidate> Found, string? Problem = null, bool Scanned = false, IReadOnlyList<string>? Domains = null);

/// <summary>
/// "Find my domain controller" on the setup page: DNS SRV records (<c>_ldap._tcp.dc._msdcs.&lt;domain&gt;</c>) for the
/// domains the container and its public address belong to (and one typed in), plus a quick scan of the browser's /24 on
/// port 389 when that's a private network SHIP vouches for, each answer confirmed by an anonymous rootDSE read. Only for
/// someone who may run setup, a few at a time, rate limited per browser, never on a public range, and done in about 5
/// seconds.
/// </summary>
internal sealed partial class DomainControllerFinder(
    IDomainControllerProbe probe, SetupCodeService setup, IConfiguration configuration, TimeProvider timeProvider, ILogger<DomainControllerFinder> logger)
{
    public const int ScanParallelism = 32;
    public const int MaxDomains = 8;
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromMilliseconds(300);
    public static readonly TimeSpan Budget = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(10);
    private const int MaxRunning = 2;
    private const int MaxRemembered = 1000;

    private readonly ConcurrentDictionary<string, Attempt> _recent = new(StringComparer.Ordinal);
    private int _running;

    /// <param name="unlockedWith">Which setup code (or home network rule) unlocked the page; nothing is looked for otherwise.</param>
    /// <param name="client">The browser, for the rate limit and the log.</param>
    /// <param name="privateClient">The browser's address when it's a private one SHIP vouches for (<see cref="Hosting.ProxyTrust.PrivateClient"/>); only then is its /24 scanned.</param>
    /// <param name="typedDomain">A domain the admin typed, asked about in DNS too.</param>
    public async Task<DomainControllerSearch> FindAsync(long? unlockedWith, string client, string? privateClient, string? typedDomain, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (setup.LockedReason(unlockedWith) is { } locked)
        {
            return Refuse(client, locked);
        }

        var typed = string.IsNullOrWhiteSpace(typedDomain) ? null : CleanDomain(typedDomain);
        if (typedDomain is not null && !string.IsNullOrWhiteSpace(typedDomain) && typed is null)
        {
            return new DomainControllerSearch([], "Enter a domain name, for example example.local.");
        }

        var now = timeProvider.GetUtcNow();
        while (true)
        {
            if (_recent.TryGetValue(client, out var last) && now - last.At < MinInterval)
            {
                // A search for the same thing that's still running is shared, not answered with "none found" before it ends.
                return string.Equals(last.Domain, typed, StringComparison.Ordinal)
                    ? await last.Result.Task.WaitAsync(cancellationToken)
                    : Refuse(client, "SHIP looked a moment ago. Wait a few seconds, then try again.");
            }

            // The browser's slot first, then a global one, so a request arriving at this very moment shares this attempt
            // (whatever its outcome) instead of racing it for the last global slot.
            var mine = new Attempt(now, typed, new TaskCompletionSource<DomainControllerSearch>(TaskCreationOptions.RunContinuationsAsynchronously));
            if (last is null ? !_recent.TryAdd(client, mine) : !_recent.TryUpdate(client, mine, last))
            {
                continue;
            }

            if (Interlocked.Increment(ref _running) > MaxRunning)
            {
                Interlocked.Decrement(ref _running);
                _recent.TryRemove(KeyValuePair.Create(client, mine));
                var busy = Refuse(client, "SHIP is already looking for domain controllers. Try again in a few seconds.");
                mine.Result.TrySetResult(busy);
                return busy;
            }

            try
            {
                var result = await SearchAsync(client, privateClient, typed, now, cancellationToken);
                mine.Result.TrySetResult(result);
                return result;
            }
            catch
            {
                // Whoever waits on this search isn't left hanging; the rate limit still counts it.
                mine.Result.TrySetResult(new DomainControllerSearch([], "SHIP couldn't finish looking. Try again in a few seconds."));
                throw;
            }
            finally
            {
                Interlocked.Decrement(ref _running);
            }
        }
    }

    private async Task<DomainControllerSearch> SearchAsync(string client, string? privateClient, string? typed, DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (_recent.Count >= MaxRemembered)
        {
            // Removed only as they were seen: a browser that started a fresh search meanwhile keeps it.
            foreach (var stale in _recent.Where(entry => now - entry.Value.At >= MinInterval).ToList())
            {
                _recent.TryRemove(stale);
            }
        }

        using var timeout = new CancellationTokenSource(Budget, timeProvider);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        var scanFrom = ScanNetwork(privateClient);
        var found = new ConcurrentBag<DomainControllerCandidate>();
        var work = new List<Task>();
        if (scanFrom is not null)
        {
            work.Add(ScanAsync(scanFrom.Value, found, budget.Token));
        }

        // The container's own domains take a DNS lookup too, so they come out of the same budget (the scan is already going).
        IReadOnlyList<string> local = [];
        try
        {
            local = await probe.LocalDomainsAsync(budget.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
        }

        var domains = CandidateDomains(local, configuration["Ship:Hosting:PublicUrl"], typed);
        work.AddRange(domains.Select(domain => FromDnsAsync(domain, scanFrom, found, budget.Token)));
        try
        {
            await Task.WhenAll(work);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Out of time: show what was found so far.
        }

        var result = new DomainControllerSearch(Merge(found), null, scanFrom is not null, domains);
        var asked = string.Join(", ", domains);
        var scanned = scanFrom?.ToString() ?? "no network scan";
        LogFound(logger, result.Found.Count, client, asked, scanned);
        return result;
    }

    /// <summary>
    /// The domains to ask DNS about, most likely first: one typed in, the container's own search domains and domain, then the
    /// parent domains of the site's public address (<c>ship.example.com</c> gives <c>example.com</c>). At most <see cref="MaxDomains"/>.
    /// </summary>
    internal static IReadOnlyList<string> CandidateDomains(IEnumerable<string?> local, string? publicUrl, string? typed)
    {
        var candidates = new List<string?> { typed };
        candidates.AddRange(local);
        if (Uri.TryCreate(publicUrl, UriKind.Absolute, out var url) && url.HostNameType == UriHostNameType.Dns)
        {
            var labels = url.Host.Split('.');
            for (var skip = 1; labels.Length - skip >= 2; skip++)
            {
                candidates.Add(string.Join('.', labels.Skip(skip)));
            }
        }

        return [.. candidates.Select(CleanDomain).OfType<string>().Distinct(StringComparer.Ordinal).Take(MaxDomains)];
    }

    /// <summary>
    /// The network to scan: the IPv4 /24 around the browser's address, only when that's a private one (never loopback, never
    /// a public range); null otherwise.
    /// </summary>
    internal static IPNetwork? ScanNetwork(string? privateClient)
    {
        if (NetworkRanges.ParseAddress(privateClient) is not { AddressFamily: AddressFamily.InterNetwork } address ||
            IPAddress.IsLoopback(address) || !NetworkRanges.IsPrivate(address))
        {
            return null;
        }

        var bytes = address.GetAddressBytes();
        bytes[3] = 0;
        return new IPNetwork(new IPAddress(bytes), 24);
    }

    private static string? CleanDomain(string? domain)
    {
        var value = domain?.Trim().TrimEnd('.').ToLowerInvariant();
        return value is { Length: > 0 and <= 253 } && DomainPattern().IsMatch(value) ? value : null;
    }

    // What DNS names is shown as it is; the directory is only asked (an LDAP read) at an address inside the browser's own
    // vouched private /24, the one network setup may touch, never wherever DNS points.
    private async Task FromDnsAsync(string domain, IPNetwork? network, ConcurrentBag<DomainControllerCandidate> found, CancellationToken cancellationToken)
    {
        IReadOnlyList<string> targets;
        try
        {
            targets = await probe.ResolveSrvAsync($"_ldap._tcp.dc._msdcs.{domain}", cancellationToken);
        }
        catch (Exception ex) when (IsBadAnswer(ex))
        {
            return;
        }

        // A target that isn't a host name (too long, odd characters) is never a candidate, whatever resolving it would do.
        await Task.WhenAll(targets.Select(CleanDomain).OfType<string>().Distinct(StringComparer.Ordinal).Take(8).Select(async target =>
        {
            // A malformed answer (a name too long to resolve, a garbled reply) skips that one candidate, never the search.
            try
            {
                var addresses = await probe.ResolveAsync(target, cancellationToken);
                var address = addresses.Count > 0 ? addresses[0] : null;
                var rootDse = address is not null && network is { } inside && inside.Contains(address)
                    ? await probe.ReadRootDseAsync(address, cancellationToken)
                    : null;
                found.Add(new DomainControllerCandidate(rootDse?.DnsHostName ?? target, rootDse?.DomainName ?? domain, address?.ToString(), rootDse?.DefaultNamingContext, "DNS"));
            }
            catch (Exception ex) when (IsBadAnswer(ex))
            {
            }
        }));
    }

    private static bool IsBadAnswer(Exception ex) =>
        ex is ArgumentException or FormatException or System.Net.Sockets.SocketException or IOException or System.Formats.Asn1.AsnContentException;

    private async Task ScanAsync(IPNetwork network, ConcurrentBag<DomainControllerCandidate> found, CancellationToken cancellationToken)
    {
        var first = network.BaseAddress.GetAddressBytes();
        using var gate = new SemaphoreSlim(ScanParallelism);
        await Task.WhenAll(Enumerable.Range(1, 254).Select(async host =>
        {
            var address = new IPAddress([first[0], first[1], first[2], (byte)host]);
            await gate.WaitAsync(cancellationToken);
            try
            {
                if (await probe.IsOpenAsync(address, 389, ConnectTimeout, cancellationToken) &&
                    await probe.ReadRootDseAsync(address, cancellationToken) is { IsDomainController: true, DnsHostName: { } name } rootDse)
                {
                    found.Add(new DomainControllerCandidate(name, rootDse.DomainName, address.ToString(), rootDse.DefaultNamingContext, "Network scan"));
                }
            }
            catch (Exception ex) when (IsBadAnswer(ex))
            {
                // Something odd at this address; the rest of the network still counts.
            }
            finally
            {
                gate.Release();
            }
        }));
    }

    // One card per DC: what DNS said and what the scan found, the confirmed details (rootDSE) winning.
    private static List<DomainControllerCandidate> Merge(IEnumerable<DomainControllerCandidate> found) =>
        [.. found
            .GroupBy(candidate => candidate.HostName.ToLowerInvariant())
            .Select(group => group.OrderByDescending(candidate => candidate.NamingContext is not null).First())
            .OrderBy(candidate => candidate.HostName, StringComparer.OrdinalIgnoreCase)
            .Take(20)];

    private DomainControllerSearch Refuse(string client, string problem)
    {
        LogRefused(logger, client, problem);
        return new DomainControllerSearch([], problem);
    }

    // One browser's latest search: when it started, for which typed domain, and its result once it's done.
    private sealed record Attempt(DateTimeOffset At, string? Domain, TaskCompletionSource<DomainControllerSearch> Result);

    [GeneratedRegex(@"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainPattern();

    [LoggerMessage(EventId = 3411, Level = LogLevel.Information, Message = "Setup looked for domain controllers for {Client} and found {Count} (DNS for {Domains}; {Scan}).")]
    private static partial void LogFound(ILogger logger, int count, string client, string domains, string scan);

    [LoggerMessage(EventId = 3412, Level = LogLevel.Warning, Message = "Setup didn't look for domain controllers for {Client}: {Reason}")]
    private static partial void LogRefused(ILogger logger, string client, string reason);
}
