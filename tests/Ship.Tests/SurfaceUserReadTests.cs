using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>The admin.user card reads its subject while the admin check runs, not after it (SH-26).</summary>
public class SurfaceUserReadTests
{
    [Fact]
    public async Task The_card_takes_the_read_started_when_the_host_named_the_subject_and_reads_no_more()
    {
        const string Session = "portal-session-surface-read-0001";
        var asked = new List<string>();
        await using var portal = await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup },
            wrapBroker: inner => new Recording(inner, asked));
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));
        using var scope = portal.Factory.Services.CreateScope();
        var read = scope.ServiceProvider.GetRequiredService<SurfaceUserRead>();
        var ann = FakeDirectory.Ann.Summary.Id;
        int Reads() { lock (asked) { return asked.Count(operation => operation == AdminOperations.GetUser); } }

        read.Start(principal, ann);
        read.Start(principal, ann);
        var taken = await read.TakeOrRead(principal, ann);
        read.Start(principal, ann);

        Assert.Equal(ann, taken.Value?.Summary.Id);
        Assert.Equal(1, Reads());
        // Someone else: a read of its own.
        var other = await read.TakeOrRead(principal, FakeDirectory.LockedBob.Summary.Id);
        Assert.Equal(FakeDirectory.LockedBob.Summary.Id, other.Value?.Summary.Id);
        Assert.Equal(2, Reads());
    }

    [Fact]
    public async Task Once_the_admin_check_says_no_nothing_more_is_read_ahead()
    {
        const string Session = "portal-session-surface-read-0002";
        var asked = new List<string>();
        await using var portal = await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup },
            wrapBroker: inner => new Recording(inner, asked));
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));
        using var scope = portal.Factory.Services.CreateScope();
        var read = scope.ServiceProvider.GetRequiredService<SurfaceUserRead>();
        int Reads() { lock (asked) { return asked.Count(operation => operation == AdminOperations.GetUser); } }

        read.Start(principal, FakeDirectory.Ann.Summary.Id);
        read.Stop();
        var before = Reads();
        read.Start(principal, FakeDirectory.LockedBob.Summary.Id);
        read.Start(principal, FakeDirectory.Ann.Summary.Id);

        Assert.Equal(before, Reads());
        Assert.True(before <= 1);
    }

    [Fact]
    public void The_card_reads_ahead_only_while_the_admin_check_is_out_or_said_yes()
    {
        var page = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Ship.Portal", "Components", "Pages", "DockSurface.razor"));

        Assert.Contains("(!_capabilitiesRead || _capabilities?.IsAdmin == true)", page, StringComparison.Ordinal);
        Assert.Contains("UserRead.Stop();", page, StringComparison.Ordinal);
    }

    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return directory.FullName;
    }

    private sealed class Recording(IBrokerRequestHandler inner, List<string> asked) : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            lock (asked)
            {
                asked.Add(request.Operation);
            }

            return inner.HandleAsync(request, cancellationToken);
        }
    }
}
