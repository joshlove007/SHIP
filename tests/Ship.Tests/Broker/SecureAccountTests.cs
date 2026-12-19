using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.SecureAccount;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>A link key that's the same for every broker made with the same seed, like one kept in the data folder.</summary>
internal sealed class FixedSecureLinkKey(byte seed) : ISecureLinkKey
{
    public ReadOnlyMemory<byte> Value { get; } = Enumerable.Repeat(seed, 32).ToArray();
}

public class SecureAccountTests
{
    private const string PortalAddress = "https://passwords.example.test";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeMailer _mailer = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["SecureAccount:PortalAddress"] = PortalAddress,
    };

    private IBrokerRequestHandler? _broker;
    private IServiceProvider? _services;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
        services: services =>
        {
            services.AddSingleton<IBrokerMailer>(_mailer);
            services.AddSingleton<ISecureLinkKey>(new FixedSecureLinkKey(7));
        },
        built: provider => _services = provider);

    private SecureAccountLinks Links
    {
        get
        {
            _ = Broker;
            return _services!.GetRequiredService<SecureAccountLinks>();
        }
    }

    private Task<BrokerResponse> SecureAsync(string token) => Broker.SendAsync(_time, SessionOperations.SecureAccount, new SecureAccountRequest(token));

    private static string TokenOf(Uri link) => Uri.UnescapeDataString(link.Query[(link.Query.IndexOf("t=", StringComparison.Ordinal) + 2)..]);

    [Fact]
    public async Task A_link_secures_the_account_it_was_made_for_once_and_says_so_loudly()
    {
        var link = Links.LinkFor(FakeDirectory.Josh)!;

        var first = await SecureAsync(TokenOf(link));
        var second = await SecureAsync(TokenOf(link));

        Assert.Equal($"{PortalAddress}/secure-account", link.GetLeftPart(UriPartial.Path));
        Assert.DoesNotContain("josh", link.AbsoluteUri, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(FakeDirectory.Josh.Sid, link.AbsoluteUri, StringComparison.OrdinalIgnoreCase);
        Assert.True(first.Success, first.ErrorMessage);
        Assert.Equal(new SecureAccountResult(FakeDirectory.Josh.Sid, FakeDirectory.Josh.SamAccountName), first.PayloadAs<SecureAccountResult>());
        Assert.Equal(SessionErrorCodes.InvalidLink, second.ErrorCode);
        var logs = _logs.GetSnapshot();
        Assert.Contains(logs, record => record.Id.Id == 5201 && record.Level == Microsoft.Extensions.Logging.LogLevel.Critical && record.Message.Contains("josh.lovelace", StringComparison.Ordinal));
        Assert.Contains(logs, record => record.Id.Id == 5202 && record.Message.Contains("used already", StringComparison.Ordinal));
        Assert.DoesNotContain(logs, record => record.Message.Contains(TokenOf(link), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Expired_tampered_foreign_and_switched_off_links_all_get_the_same_answer()
    {
        var expired = TokenOf(Links.LinkFor(FakeDirectory.Josh)!);
        var valid = TokenOf(Links.LinkFor(FakeDirectory.Josh)!);
        var tampered = valid[..^3] + (valid[^3] == 'A' ? 'B' : 'A') + valid[^2..];
        var foreignLinks = (SecureAccountLinks)ActivatorUtilities.CreateInstance(_services!, typeof(SecureAccountLinks), new FixedSecureLinkKey(8));
        var foreign = foreignLinks.CreateToken(FakeDirectory.Josh, TimeSpan.FromDays(7));

        _time.Advance(TimeSpan.FromDays(7));
        var answers = new List<BrokerResponse> { await SecureAsync(expired), await SecureAsync(tampered), await SecureAsync(foreign), await SecureAsync("w1.garbage"), await SecureAsync(new string('a', 2000)) };

        Assert.All(answers, answer => Assert.Equal((SessionErrorCodes.InvalidLink, "This link can't be used."), (answer.ErrorCode, answer.ErrorMessage)));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5202 && record.Message.Contains("expired", StringComparison.Ordinal));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 5201);
    }

    [Fact]
    public async Task A_lifetime_shortened_in_settings_applies_to_links_already_sent_and_turning_links_off_stops_them()
    {
        var token = TokenOf(Links.LinkFor(FakeDirectory.Josh)!);
        var another = TokenOf(Links.LinkFor(FakeDirectory.Josh)!);
        _time.Advance(TimeSpan.FromDays(2));

        await using var shortened = await PolicyBrokerAsync(new() { ["SecureAccount:LinkLifetime"] = "1.00:00:00" });
        await using var off = await PolicyBrokerAsync(new() { ["SecureAccount:Enabled"] = "false" });
        await using var noAddress = await PolicyBrokerAsync(new() { ["SecureAccount:PortalAddress"] = null });

        Assert.Equal(SessionErrorCodes.InvalidLink, (await shortened.SendAsync(token)).ErrorCode);
        Assert.Equal(SessionErrorCodes.InvalidLink, (await off.SendAsync(another)).ErrorCode);
        Assert.Null(off.Links.LinkFor(FakeDirectory.Josh));
        Assert.Null(noAddress.Links.LinkFor(FakeDirectory.Josh));
        Assert.True((await SecureAsync(another)).Success);
    }

    [Fact]
    public void Used_links_stay_used_across_a_restart_and_an_unreadable_list_refuses_every_older_link()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, "secure-links-used.json");
        var issued = _time.GetUtcNow();
        var expires = issued.AddDays(7);
        SecureLinkUses Open() => new(new SecureLinkStorage(path), _time, NullLogger<SecureLinkUses>.Instance);

        Assert.True(Open().TryUse("aa", issued, expires));
        Assert.False(Open().TryUse("aa", issued, expires));
        Assert.True(Open().TryUse("bb", issued, expires));

        File.WriteAllText(path, "{ not json");
        _time.Advance(TimeSpan.FromMinutes(1));
        var damaged = Open();
        Assert.False(damaged.TryUse("cc", issued, expires));
        Assert.True(damaged.TryUse("dd", _time.GetUtcNow(), expires));
        Assert.False(Open().TryUse("ee", issued, expires));
    }

    [Fact]
    public async Task Security_emails_carry_the_link_only_when_the_portal_address_is_set()
    {
        _directory.Add("2001", "ann.example", "ann@personal.example");
        var session = await Broker.SignInAsync(_time);
        var target = FakeDirectory.Ann.Summary.Id.ToString("D");

        var reset = await Broker.SendAsync(_time, AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(session, target, "Brand-New-Passw0rd", MustChangeAtNextSignIn: true, Unlock: false, Notify: true));
        var mail = await _mailer.NextAsync();

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Contains($"Wasn't you? Secure your account", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains($"{PortalAddress}/secure-account?t=w1.", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains($"href=\"{PortalAddress}/secure-account?t=w1.", mail.HtmlBody, StringComparison.Ordinal);
        var token = mail.TextBody[(mail.TextBody.IndexOf("?t=", StringComparison.Ordinal) + 3)..].Trim();
        var used = await SecureAsync(Uri.UnescapeDataString(token));
        Assert.Equal(FakeDirectory.Ann.Summary.Sid, used.PayloadAs<SecureAccountResult>()?.Sid);
    }

    [Theory]
    [InlineData("http://passwords.example.test", false)]
    [InlineData("https://user@passwords.example.test", false)]
    [InlineData("https://passwords.example.test/?a=1", false)]
    [InlineData("passwords.example.test", false)]
    [InlineData("https://passwords.example.test/ship", true)]
    [InlineData("http://localhost:5700", true)]
    public void Only_a_plain_https_portal_address_is_accepted(string address, bool accepted)
    {
        var policy = new SecureAccountPolicy { PortalAddress = address };

        var errors = policy.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(policy)).ToList();

        Assert.Equal(accepted, errors.Count == 0);
        Assert.Equal(accepted, policy.PortalBase is not null);
    }

    [Fact]
    public async Task Admins_sign_a_user_out_everywhere_through_the_admin_checks_and_it_is_recorded()
    {
        var session = await Broker.SignInAsync(_time);
        var target = FakeDirectory.Ann.Summary.Id.ToString("D");

        var allowed = await Broker.SendAsync(_time, AdminOperations.SignOutSessions, new AdminUserRequest(session, target));
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var refused = await Broker.SendAsync(_time, AdminOperations.SignOutSessions, new AdminUserRequest(session, target));

        Assert.True(allowed.Success, allowed.ErrorMessage);
        Assert.Equal(FakeDirectory.Ann.Summary.Sid, allowed.PayloadAs<AdminUserDetails>()!.Summary.Sid);
        Assert.Equal(AdminErrorCodes.NotAdmin, refused.ErrorCode);
        var audit = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 5200);
        Assert.Contains("josh.lovelace", audit.Message, StringComparison.Ordinal);
        Assert.Contains(FakeDirectory.Ann.Summary.SamAccountName, audit.Message, StringComparison.Ordinal);
    }

    private async Task<PolicyBroker> PolicyBrokerAsync(Dictionary<string, string?> extra)
    {
        IServiceProvider? services = null;
        var policy = new Dictionary<string, string?>(_policy);
        foreach (var (key, value) in extra)
        {
            policy[key] = value;
        }

        var broker = TestBroker.Create(_directory, _time, policy: policy,
            services: collection => collection.AddSingleton<ISecureLinkKey>(new FixedSecureLinkKey(7)), built: provider => services = provider);
        await Task.CompletedTask;
        return new PolicyBroker(broker, services!, _time);
    }

    private sealed class PolicyBroker(IBrokerRequestHandler broker, IServiceProvider services, TimeProvider time) : IAsyncDisposable
    {
        public SecureAccountLinks Links => services.GetRequiredService<SecureAccountLinks>();

        public Task<BrokerResponse> SendAsync(string token) => broker.SendAsync(time, SessionOperations.SecureAccount, new SecureAccountRequest(token));

        public ValueTask DisposeAsync() => (services as IAsyncDisposable)?.DisposeAsync() ?? ValueTask.CompletedTask;
    }
}
