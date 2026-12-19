using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Broker;
using Ship.Portal.Discovery;

namespace Ship.Tests.RemoteInstall;

public sealed class DomainControllerFinderTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(DateTimeOffset.UtcNow);
    private readonly FakeProbe _probe = new();
    private readonly TempDirectory _data = new();
    private readonly SetupCodeService _setup;
    private readonly DomainControllerFinder _finder;

    public DomainControllerFinderTests()
    {
        _setup = new SetupCodeService(new BrokerTrustStore(_data.Path), _time, NullLogger<SetupCodeService>.Instance);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Ship:Hosting:PublicUrl"] = "https://ship.josh-nas.com" }).Build();
        _finder = new DomainControllerFinder(_probe, _setup, configuration, _time, NullLogger<DomainControllerFinder>.Instance);
    }

    private long? Unlocked => _setup.CurrentGeneration;

    public void Dispose() => _data.Dispose();

    [Fact]
    public void Domains_come_from_what_was_typed_the_container_and_the_public_address()
    {
        var domains = DomainControllerFinder.CandidateDomains(["local.josh-nas.com", "LOCAL.josh-nas.com.", "", null, "bad domain!"], "https://ship.passwords.josh-nas.com/", "Typed.Example");

        Assert.Equal(["typed.example", "local.josh-nas.com", "passwords.josh-nas.com", "josh-nas.com"], domains);
        Assert.Empty(DomainControllerFinder.CandidateDomains([], "https://192.168.0.5", null));
    }

    [Theory]
    [InlineData("192.168.0.1", "192.168.0.0/24")]
    [InlineData("10.20.30.40", "10.20.30.0/24")]
    [InlineData("203.0.113.5", null)]
    [InlineData("127.0.0.1", null)]
    [InlineData("fd00::5", null)]
    [InlineData(null, null)]
    public void Only_a_private_IPv4_network_is_ever_scanned(string? client, string? expected) =>
        Assert.Equal(expected, DomainControllerFinder.ScanNetwork(client)?.ToString());

    [Fact]
    public async Task Nothing_is_looked_for_without_the_code_or_the_home_network()
    {
        var search = await _finder.FindAsync(null, "203.0.113.5", null, null, TestContext.Current.CancellationToken);

        Assert.NotNull(search.Problem);
        Assert.Empty(_probe.Asked);
        Assert.Equal(0, _probe.Connects);
    }

    [Fact]
    public async Task Josh_finds_his_DC_by_scanning_his_home_network_a_few_at_a_time()
    {
        _probe.Directories[IPAddress.Parse("192.168.0.15")] = new RootDse("WIN25VM01.local.josh-nas.com", "DC=local,DC=josh-nas,DC=com", true);
        _probe.Directories[IPAddress.Parse("192.168.0.30")] = new RootDse("nas.local", null, false);

        var search = await _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", null, TestContext.Current.CancellationToken);

        var dc = Assert.Single(search.Found);
        Assert.Equal(new DomainControllerCandidate("WIN25VM01.local.josh-nas.com", "local.josh-nas.com", "192.168.0.15", "DC=local,DC=josh-nas,DC=com", "Network scan"), dc);
        Assert.True(search.Scanned);
        Assert.Equal(254, _probe.Connects);
        Assert.InRange(_probe.MaxParallel, 1, DomainControllerFinder.ScanParallelism);
        Assert.Contains("_ldap._tcp.dc._msdcs.josh-nas.com", _probe.Asked);
    }

    [Fact]
    public async Task DNS_names_DCs_without_touching_them_for_someone_who_isnt_on_a_private_network()
    {
        _probe.Srv["_ldap._tcp.dc._msdcs.example.local"] = ["dc1.example.local"];
        _probe.Hosts["dc1.example.local"] = IPAddress.Parse("10.0.0.5");
        _probe.Directories[IPAddress.Parse("10.0.0.5")] = new RootDse("DC1.example.local", "DC=example,DC=local", true);

        var search = await _finder.FindAsync(Unlocked, "203.0.113.5", null, "example.local", TestContext.Current.CancellationToken);

        // What DNS said, unconfirmed: no LDAP read and no naming context.
        Assert.Equal(new DomainControllerCandidate("dc1.example.local", "example.local", "10.0.0.5", null, "DNS"), Assert.Single(search.Found));
        Assert.False(search.Scanned);
        Assert.Equal(0, _probe.Connects);
        Assert.Empty(_probe.RootDseReads);
    }

    [Fact]
    public async Task DNS_results_are_confirmed_only_inside_the_browsers_own_network()
    {
        _probe.Srv["_ldap._tcp.dc._msdcs.example.local"] = ["dc1.example.local", "dc2.example.local"];
        _probe.Hosts["dc1.example.local"] = IPAddress.Parse("192.168.0.20");
        _probe.Hosts["dc2.example.local"] = IPAddress.Parse("198.51.100.7");
        _probe.Directories[IPAddress.Parse("192.168.0.20")] = new RootDse("DC1.example.local", "DC=example,DC=local", true);
        _probe.Directories[IPAddress.Parse("198.51.100.7")] = new RootDse("DC2.example.local", "DC=example,DC=local", true);

        var search = await _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", "example.local", TestContext.Current.CancellationToken);

        Assert.Contains(search.Found, dc => dc is { HostName: "DC1.example.local", Address: "192.168.0.20", NamingContext: "DC=example,DC=local" });
        Assert.Contains(new DomainControllerCandidate("dc2.example.local", "example.local", "198.51.100.7", null, "DNS"), search.Found);
        Assert.DoesNotContain(IPAddress.Parse("198.51.100.7"), _probe.RootDseReads);
    }

    [Fact]
    public async Task A_malformed_DNS_answer_skips_that_candidate_and_keeps_the_rest()
    {
        // A name too long to be one (which simply doesn't resolve here, so only the name check keeps it out), a name with a
        // character no host name has, and one whose lookup throws.
        _probe.Srv["_ldap._tcp.dc._msdcs.example.local"] = [new string('a', 300) + ".example.local", "dc_1 <x>.example.local", "dc2.example.local", "dc1.example.local"];
        _probe.ResolveThrows.Add("dc2.example.local");
        _probe.Hosts["dc1.example.local"] = IPAddress.Parse("10.0.0.5");

        var search = await _finder.FindAsync(Unlocked, "203.0.113.5", null, "example.local", TestContext.Current.CancellationToken);

        Assert.Null(search.Problem);
        Assert.Equal("dc1.example.local", Assert.Single(search.Found).HostName);
    }

    [Fact]
    public async Task Each_browser_looks_at_most_every_few_seconds()
    {
        var ct = TestContext.Current.CancellationToken;
        var first = await _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", null, ct);
        var again = await _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", null, ct);
        var other = await _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", "example.local", ct);
        _time.Advance(DomainControllerFinder.MinInterval);
        var later = await _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", "example.local", ct);

        Assert.Same(first, again);
        Assert.NotNull(other.Problem);
        Assert.Null(later.Problem);
        Assert.Equal(2 * 254, _probe.Connects);
    }

    [Fact]
    public async Task A_typed_name_that_isnt_a_domain_is_refused()
    {
        var search = await _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", "not a domain", TestContext.Current.CancellationToken);

        Assert.NotNull(search.Problem);
        Assert.Equal(0, _probe.Connects);
    }

    private sealed class FakeProbe : IDomainControllerProbe
    {
        private int _parallel;

        public ConcurrentDictionary<string, IReadOnlyList<string>> Srv { get; } = new(StringComparer.OrdinalIgnoreCase);

        public ConcurrentDictionary<string, IPAddress> Hosts { get; } = new(StringComparer.OrdinalIgnoreCase);

        public ConcurrentDictionary<IPAddress, RootDse> Directories { get; } = new();

        public ConcurrentBag<string> Asked { get; } = [];

        public int Connects;

        public int MaxParallel;

        public Task<IReadOnlyList<string>> ResolveSrvAsync(string name, CancellationToken cancellationToken)
        {
            Asked.Add(name);
            return Task.FromResult(Srv.GetValueOrDefault(name) ?? []);
        }

        /// <summary>When set, resolving these names throws, as Dns.GetHostAddressesAsync does for a name longer than 255 characters.</summary>
        public HashSet<string> ResolveThrows { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken) =>
            ResolveThrows.Contains(host)
                ? throw new ArgumentOutOfRangeException(nameof(host))
                : Task.FromResult<IReadOnlyList<IPAddress>>(Hosts.TryGetValue(host, out var address) ? [address] : []);

        public async Task<bool> IsOpenAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Connects);
            var now = Interlocked.Increment(ref _parallel);
            int seen;
            while ((seen = Volatile.Read(ref MaxParallel)) < now && Interlocked.CompareExchange(ref MaxParallel, now, seen) != seen)
            {
            }

            await Task.Yield();
            Interlocked.Decrement(ref _parallel);
            return port == 389 && Directories.ContainsKey(address);
        }

        public ConcurrentBag<IPAddress> RootDseReads { get; } = [];

        public Task<RootDse?> ReadRootDseAsync(IPAddress address, CancellationToken cancellationToken)
        {
            RootDseReads.Add(address);
            return Task.FromResult(Directories.GetValueOrDefault(address));
        }

        /// <summary>When set, looking up the container's own domains waits for it (or until cancelled), like a DNS server that doesn't answer.</summary>
        public TaskCompletionSource? LocalDomainsGate { get; set; }

        public async Task<IReadOnlyList<string>> LocalDomainsAsync(CancellationToken cancellationToken)
        {
            if (LocalDomainsGate is { } gate)
            {
                await gate.Task.WaitAsync(cancellationToken);
            }

            return [];
        }
    }

    [Fact]
    public async Task A_container_name_lookup_that_never_answers_stays_inside_the_time_budget()
    {
        _probe.LocalDomainsGate = new TaskCompletionSource();
        _probe.Directories[IPAddress.Parse("192.168.0.15")] = new RootDse("WIN25VM01.local.josh-nas.com", "DC=local,DC=josh-nas,DC=com", true);

        var search = _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", null, TestContext.Current.CancellationToken);
        await WaitForAsync(() => _probe.Connects == 254);
        Assert.False(search.IsCompleted);
        _time.Advance(DomainControllerFinder.Budget);
        var result = await search.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Assert.Null(result.Problem);
        Assert.Equal("WIN25VM01.local.josh-nas.com", Assert.Single(result.Found).HostName);
        Assert.Equal(["josh-nas.com"], result.Domains);
    }

    [Fact]
    public async Task A_second_request_while_the_first_still_runs_gets_its_result_not_none_found()
    {
        var ct = TestContext.Current.CancellationToken;
        _probe.LocalDomainsGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _probe.Directories[IPAddress.Parse("192.168.0.15")] = new RootDse("WIN25VM01.local.josh-nas.com", "DC=local,DC=josh-nas,DC=com", true);

        var first = _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", null, ct);
        var second = _finder.FindAsync(Unlocked, "192.168.0.1", "192.168.0.1", null, ct);
        Assert.False(second.IsCompleted);
        _probe.LocalDomainsGate.SetResult();

        var result = await first.WaitAsync(TimeSpan.FromSeconds(30), ct);
        Assert.Same(result, await second.WaitAsync(TimeSpan.FromSeconds(30), ct));
        Assert.Single(result.Found);
        Assert.Equal(254, _probe.Connects);
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        for (var i = 0; i < 3000 && !condition(); i++)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        Assert.True(condition());
    }

    [Theory]
    [InlineData(0x82)] // SERVFAIL
    [InlineData(0x85)] // REFUSED
    [InlineData(0x83)] // NXDOMAIN
    public void A_DNS_error_answer_is_no_answer_so_the_next_server_is_asked(byte flags)
    {
        var answer = NetworkDomainControllerProbe.DnsQuery("_ldap._tcp.dc._msdcs.example.local", out var id);
        answer[2] = 0x81;
        answer[3] = flags;

        Assert.Null(NetworkDomainControllerProbe.ParseSrv(answer, id));
        answer[3] = 0x80;
        Assert.Empty(NetworkDomainControllerProbe.ParseSrv(answer, id)!);
    }

    [Fact]
    public async Task An_LDAP_message_length_written_in_four_bytes_is_read()
    {
        var ct = TestContext.Current.CancellationToken;
        // SearchResultDone (success), its SEQUENCE length in the 4-byte long form Active Directory uses.
        byte[] done = [0x30, 0x84, 0, 0, 0, 0x0C, 0x02, 0x01, 0x01, 0x65, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];

        var message = await NetworkDomainControllerProbe.ReadMessageAsync(new MemoryStream(done), ct);

        Assert.Equal(done, message);
        Assert.Equal(5, NetworkDomainControllerProbe.ParseMessage(message!).Op);
        Assert.Null(await NetworkDomainControllerProbe.ReadMessageAsync(new MemoryStream([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), ct));
        Assert.Null(await NetworkDomainControllerProbe.ReadMessageAsync(new MemoryStream([0x30, 0x85, 0, 0, 0, 0, 0x0C]), ct));
    }

    [Fact]
    public void The_wire_formats_round_trip()
    {
        var query = NetworkDomainControllerProbe.DnsQuery("_ldap._tcp.dc._msdcs.example.local", out var id);
        // An answer: the question echoed, then one SRV record whose target points back into the question by compression.
        var answer = new List<byte>(query);
        answer[2] = 0x81;
        answer[3] = 0x80;
        answer[7] = 1;
        answer.AddRange([0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 60]);
        byte[] target = [3, (byte)'d', (byte)'c', (byte)'1', 0xC0, 33];
        answer.AddRange([0, (byte)(6 + target.Length), 0, 0, 0, 100, 1, 133]);
        answer.AddRange(target);

        Assert.Equal(["dc1.example.local"], NetworkDomainControllerProbe.ParseSrv([.. answer], id));
        Assert.Null(NetworkDomainControllerProbe.ParseSrv([.. answer], (ushort)(id + 1)));
        Assert.Null(NetworkDomainControllerProbe.ParseSrv([.. answer.Take(answer.Count - 3)], id));
        Assert.Equal(0x30, NetworkDomainControllerProbe.RootDseRequest()[0]);
    }
}
