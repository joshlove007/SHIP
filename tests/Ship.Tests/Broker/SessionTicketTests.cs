using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class SessionTicketTests
{
    private const string PortalSession = TestBroker.PortalSession;
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly EphemeralTicketKey _key = new();

    [Fact]
    public void A_ticket_validates_until_it_expires()
    {
        var service = new SessionTicketService(_key, _time);
        var (ticket, expires, _) = service.Issue(FakeDirectory.Josh, PortalSession, "password");

        var session = service.Validate(ticket, PortalSession);
        Assert.NotNull(session);
        Assert.Equal(FakeDirectory.Josh.Sid, session.Sid);
        Assert.Equal(expires, session.ExpiresAt);

        _time.Advance(SessionTicketService.Lifetime);
        Assert.Null(service.Validate(ticket, PortalSession));
    }

    [Fact]
    public void Tickets_from_another_key_or_with_a_changed_payload_are_rejected()
    {
        var service = new SessionTicketService(_key, _time);
        var (ticket, _, _) = service.Issue(FakeDirectory.Josh, PortalSession, "password");
        var parts = ticket.Split('.');
        var forgedPayload = parts[1][..^2] + (parts[1][^2] == 'A' ? "B" : "A") + parts[1][^1];

        Assert.Null(new SessionTicketService(new EphemeralTicketKey(), _time).Validate(ticket, PortalSession));
        Assert.Null(service.Validate($"{parts[0]}.{forgedPayload}.{parts[2]}", PortalSession));
        Assert.Null(service.Validate(ticket, "a-different-portal-session"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("t1.")]
    [InlineData("t2.")]
    [InlineData("t1.e30.AAAA")]
    [InlineData("t2.e30.AAAA")]
    [InlineData("not-a-ticket")]
    [InlineData("t1.!!!.???")]
    public void Garbage_is_rejected_without_throwing(string? ticket)
    {
        Assert.Null(new SessionTicketService(_key, _time).Validate(ticket, PortalSession));
    }

    [Fact]
    public void A_t2_ticket_records_how_the_user_signed_in_the_account_guid_and_when_the_second_factor_was_proven()
    {
        var service = new SessionTicketService(_key, _time);
        var account = FakeDirectory.Josh with { ObjectGuid = Guid.Parse("6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b") };
        var signedIn = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromSeconds(40));

        var (withCode, _, issued) = service.Issue(account, PortalSession, "password", signedIn, new SecondFactorProof(OneTimeCode: true, _time.GetUtcNow()));
        var (entraMfa, _, _) = service.Issue(account, PortalSession, "entra", signedIn, new SecondFactorProof(OneTimeCode: false, signedIn));
        var (passwordOnly, _, _) = service.Issue(account, PortalSession, "password");

        Assert.StartsWith("t2.", withCode, StringComparison.Ordinal);
        var code = service.Validate(withCode, PortalSession)!;
        Assert.Equal(issued.Amr, code.Amr);
        Assert.Equal(issued with { Amr = code.Amr }, code);
        Assert.Equal(["pwd", "otp", "mfa"], code.Amr);
        Assert.Equal(account.ObjectGuid, code.ObjectGuid);
        Assert.Equal(_time.GetUtcNow(), code.MfaAt);
        Assert.Equal(signedIn, code.SignedInAt);
        Assert.True(code.HasMfa);

        var entra = service.Validate(entraMfa, PortalSession)!;
        Assert.Equal(["pwd", "mfa"], entra.Amr);
        Assert.Equal(signedIn, entra.MfaAt);

        var password = service.Validate(passwordOnly, PortalSession)!;
        Assert.Equal(["pwd"], password.Amr);
        Assert.Null(password.MfaAt);
        Assert.False(password.HasMfa);
    }

    [Fact]
    public void A_t1_ticket_is_still_accepted_as_no_second_factor_and_an_unknown_guid()
    {
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            sid = FakeDirectory.Josh.Sid,
            sam = FakeDirectory.Josh.SamAccountName,
            m = "password",
            iat = now,
            exp = now + 3600,
            psh = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(PortalSession))),
            at = now,
        });
        var body = "t1." + Base64Url.EncodeToString(payload);
        var ticket = body + "." + Base64Url.EncodeToString(HMACSHA256.HashData(_key.Keys.Current.Span, Encoding.UTF8.GetBytes(body)));

        var session = new SessionTicketService(_key, _time).Validate(ticket, PortalSession);

        Assert.NotNull(session);
        Assert.Equal(FakeDirectory.Josh.Sid, session.Sid);
        Assert.Equal(["pwd"], session.Amr);
        Assert.Null(session.ObjectGuid);
        Assert.Null(session.MfaAt);
        Assert.Equal(_time.GetUtcNow(), session.SignedInAt);
    }
}

public sealed class TicketKeyFileTests : IDisposable
{
    private const string PortalSession = TestBroker.PortalSession;
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeLogCollector _logs = new();
    private readonly TempDirectory _folder = new();

    private string KeyPath => Path.Combine(_folder.Path, "ticket-key.bin");

    // Stands in for DPAPI: what it didn't protect can't be unprotected.
    private TicketKeyFileStorage Storage => new(KeyPath)
    {
        Protect = plain => [0x50, .. plain],
        Unprotect = stored => stored is [0x50, .. var plain] ? plain : throw new CryptographicException("Not protected here."),
    };

    private TicketKeyFile NewFile() => new(Storage, _time, new FakeLogger<TicketKeyFile>(_logs));

    private SessionTicketService Tickets(ITicketKey key) => new(key, _time);

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Sessions_survive_a_restart()
    {
        var (ticket, _, _) = Tickets(NewFile()).Issue(FakeDirectory.Josh, PortalSession, "password");

        // A second broker process (or the same one after a restart) on the same file.
        Assert.NotNull(Tickets(NewFile()).Validate(ticket, PortalSession));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5230);
        Assert.Equal([KeyPath], Directory.GetFiles(_folder.Path).Where(path => !path.EndsWith(".lock", StringComparison.Ordinal)));
    }

    [Fact]
    public void After_a_rotation_the_previous_key_still_verifies_and_a_second_rotation_ends_it()
    {
        var running = NewFile();
        var (before, _, _) = Tickets(running).Issue(FakeDirectory.Josh, PortalSession, "password");

        // ship-broker sessions rotate-key, from another process.
        Assert.True(NewFile().Rotate());
        Assert.NotNull(Tickets(NewFile()).Validate(before, PortalSession));
        var (after, _, _) = Tickets(NewFile()).Issue(FakeDirectory.Josh, PortalSession, "password");

        // The running broker picks the new key up on its next look at the file.
        Assert.Null(Tickets(running).Validate(after, PortalSession));
        _time.Advance(TicketKeyFile.RecheckInterval);
        Assert.NotNull(Tickets(running).Validate(after, PortalSession));
        Assert.NotNull(Tickets(running).Validate(before, PortalSession));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5231 && record.Message.Contains("keep working", StringComparison.Ordinal));

        Assert.True(NewFile().Rotate());
        _time.Advance(TicketKeyFile.RecheckInterval);
        Assert.Null(Tickets(running).Validate(before, PortalSession));
        Assert.NotNull(Tickets(running).Validate(after, PortalSession));
    }

    [Fact]
    public void Without_a_used_list_on_disk_reset_tokens_and_email_proofs_still_end_at_a_restart()
    {
        // Which ones were used is only remembered in memory, so the key file mustn't let them outlive it.
        var (token, _) = Resets().Issue(FakeDirectory.Josh, PortalSession, emailProven: true, correctAnswers: 0);
        var (proof, _) = Proofs().Issue(PortalSession, "ann@example.test");

        Assert.Null(Resets().Claim(token, PortalSession));
        Assert.Null(Proofs().Claim(proof, PortalSession, "ann@example.test"));

        ResetTokenService Resets() => new(NewFile(), _time, UsedTokenStorage.InMemory, NullLogger<UsedTokenList>.Instance);
        RegistrationEmailProofs Proofs() => new(NewFile(), _time, UsedTokenStorage.InMemory, NullLogger<UsedTokenList>.Instance);
    }

    [Fact]
    public void A_clock_moved_back_doesnt_hold_off_picking_up_a_rotation()
    {
        var clock = new WallAndTicksClock(_time.GetUtcNow());
        var running = new TicketKeyFile(Storage, clock, new FakeLogger<TicketKeyFile>(_logs));
        var before = running.Keys.Current.ToArray();
        NewFile().Rotate();

        clock.Now -= TimeSpan.FromMinutes(5);
        clock.Ticks += TicketKeyFile.RecheckInterval.Ticks;

        Assert.Equal(before, running.Keys.Previous!.Value.ToArray());
    }

    [Fact]
    public void A_damaged_file_is_set_aside_not_overwritten_and_a_new_key_signs_everyone_out()
    {
        var (ticket, _, _) = Tickets(NewFile()).Issue(FakeDirectory.Josh, PortalSession, "password");
        byte[] garbage = [1, 2, 3, 4];
        File.WriteAllBytes(KeyPath, garbage);

        var replaced = NewFile();

        Assert.Null(Tickets(replaced).Validate(ticket, PortalSession));
        var backup = Assert.Single(Directory.GetFiles(_folder.Path, "ticket-key.bin.bad-*"));
        Assert.Equal(garbage, File.ReadAllBytes(backup));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5232 && record.Message.Contains(backup, StringComparison.Ordinal));
        var (fresh, _, _) = Tickets(replaced).Issue(FakeDirectory.Josh, PortalSession, "password");
        Assert.NotNull(Tickets(NewFile()).Validate(fresh, PortalSession));
    }

    [Fact]
    public void A_file_that_cant_be_opened_is_left_alone_and_nothing_is_signed_until_it_can()
    {
        var (ticket, _, _) = Tickets(NewFile()).Issue(FakeDirectory.Josh, PortalSession, "password");
        var stored = File.ReadAllBytes(KeyPath);
        var starting = NewFile();

        using (new FileStream(KeyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Throws<InvalidOperationException>(() => starting.Keys);
            Assert.Throws<InvalidOperationException>(() => Tickets(starting).Issue(FakeDirectory.Josh, PortalSession, "password"));
        }

        Assert.Equal(stored, File.ReadAllBytes(KeyPath));
        Assert.Empty(Directory.GetFiles(_folder.Path, "ticket-key.bin.bad-*"));
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 5233);
        Assert.NotNull(Tickets(starting).Validate(ticket, PortalSession));
    }

    [Fact]
    public async Task Brokers_starting_at_once_all_end_up_with_the_same_key()
    {
        var files = Enumerable.Range(0, 8).Select(_ => NewFile()).ToList();
        using var start = new Barrier(files.Count);

        var keys = await Task.WhenAll(files.Select(file => Task.Factory.StartNew(
            () =>
            {
                start.SignalAndWait(TestContext.Current.CancellationToken);
                return file.Keys.Current.ToArray();
            },
            TestContext.Current.CancellationToken,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default)));

        Assert.All(keys, key => Assert.Equal(keys[0], key));
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 5230);
        Assert.Empty(Directory.GetFiles(_folder.Path, "*.tmp"));
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("false", false)]
    public void PersistentKey_false_keeps_the_key_in_memory_and_removes_the_file(string? persistentKey, bool persistent)
    {
        File.WriteAllBytes(KeyPath, Storage.Protect([1, 1, .. new byte[TicketKeys.KeyLength]]));
        var policy = new Dictionary<string, string?>();
        if (persistentKey is not null)
        {
            policy["Sessions:PersistentKey"] = persistentKey;
        }

        var services = new ServiceCollection()
            .AddSingleton<TimeProvider>(_time)
            .AddSingleton(typeof(ILogger<>), typeof(NullLogger<>))
            .AddTicketKeyFile(Storage)
            .AddShipBrokerCore(new ConfigurationBuilder().AddInMemoryCollection(policy).Build());
        using var provider = services.BuildServiceProvider();

        var key = provider.GetRequiredService<ITicketKey>();

        Assert.Equal(persistent, key is TicketKeyFile);
        Assert.Equal(persistent, File.Exists(KeyPath));
    }

    /// <summary>A clock whose wall time and monotonic timestamp the test moves separately, as when the system clock is set back.</summary>
    private sealed class WallAndTicksClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public long Ticks { get; set; }

        public override DateTimeOffset GetUtcNow() => Now;

        public override long GetTimestamp() => Ticks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    }
}

public sealed class UsedTokenListTests : IDisposable
{
    private const string PortalSession = TestBroker.PortalSession;
    private const string Email = "ann@example.test";
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeLogCollector _logs = new();
    private readonly TempDirectory _folder = new();

    // Stands in for DPAPI: what it didn't protect can't be unprotected.
    private UsedTokenStorage Storage => new(_folder.Path)
    {
        Protect = plain => [0x50, .. plain],
        Unprotect = stored => stored is [0x50, .. var plain] ? plain : throw new CryptographicException("Not protected here."),
    };

    private string ListPath => Path.Combine(_folder.Path, "test-used.bin");

    private TicketKeyFile Key() => new(new TicketKeyFileStorage(Path.Combine(_folder.Path, "ticket-key.bin")), _time, NullLogger<TicketKeyFile>.Instance);

    // Each is a broker process (or the same one after a restart) on the same files.
    private ResetTokenService Resets() => new(Key(), _time, Storage, new FakeLogger<UsedTokenList>(_logs));

    private RegistrationEmailProofs Proofs() => new(Key(), _time, Storage, new FakeLogger<UsedTokenList>(_logs));

    // Made before the first token is issued, as the token services do.
    private UsedTokenList List(int capacity = UsedTokenList.MaxEntries)
    {
        var list = new UsedTokenList(Storage, "test-used.bin", "test token", _time, new FakeLogger<UsedTokenList>(_logs), capacity);
        list.EnsureExists();
        return list;
    }

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Reset_tokens_and_email_proofs_survive_a_restart_and_still_work_once()
    {
        var (token, _) = Resets().Issue(FakeDirectory.Josh, PortalSession, emailProven: false, correctAnswers: 2, usedPwmAnswers: true);
        var (proof, _) = Proofs().Issue(PortalSession, Email);

        var resets = Resets();
        var grant = resets.Claim(token, PortalSession);
        Assert.NotNull(grant);
        // What was proven travels in the token, not in memory that a restart loses (PWM answers ask to be saved again).
        Assert.True(grant.UsedPwmAnswers);
        Assert.Equal(2, grant.CorrectAnswers);
        // Claimed by a process that's still using it (or stopped before it finished): never twice.
        Assert.Null(Resets().Claim(token, PortalSession));
        resets.Spend(grant);
        Assert.Null(Resets().Claim(token, PortalSession));

        var proofs = Proofs();
        var first = proofs.Claim(proof, PortalSession, Email);
        Assert.NotNull(first);
        // The account wasn't created (a rejected password, say): the proof works again, after a restart too, then once only.
        proofs.Release(first);
        var restarted = Proofs();
        var second = restarted.Claim(proof, PortalSession, Email);
        Assert.NotNull(second);
        restarted.Spend(second);
        Assert.Null(Proofs().Claim(proof, PortalSession, Email));

        // Only hashes of the IDs are kept.
        var stored = File.ReadAllText(Path.Combine(_folder.Path, ResetTokenService.UsedListFileName));
        Assert.DoesNotContain(grant.TokenId, stored, StringComparison.Ordinal);
        Assert.DoesNotContain(second.ProofId, File.ReadAllText(Path.Combine(_folder.Path, RegistrationEmailProofs.UsedListFileName)), StringComparison.Ordinal);
    }

    [Fact]
    public void A_list_lost_after_tokens_were_issued_refuses_them_and_new_ones_still_work()
    {
        var (token, _) = Resets().Issue(FakeDirectory.Josh, PortalSession, emailProven: true, correctAnswers: 0);
        var resets = Resets();
        resets.Spend(resets.Claim(token, PortalSession)!);
        var (unused, _) = Resets().Issue(FakeDirectory.Josh, PortalSession, emailProven: true, correctAnswers: 0);

        File.Delete(Path.Combine(_folder.Path, ResetTokenService.UsedListFileName));
        _time.Advance(TimeSpan.FromSeconds(1));

        // Which ones were used is unknown now: every token issued before is refused, the spent one included.
        Assert.Null(Resets().Claim(token, PortalSession));
        Assert.Null(Resets().Claim(unused, PortalSession));
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 5239);
        _time.Advance(TimeSpan.FromSeconds(1));
        var (fresh, _) = Resets().Issue(FakeDirectory.Josh, PortalSession, emailProven: true, correctAnswers: 0);
        Assert.NotNull(Resets().Claim(fresh, PortalSession));

        // Lost again, and this time a new token is issued first: the list is made then, still refusing what came before.
        File.Delete(Path.Combine(_folder.Path, ResetTokenService.UsedListFileName));
        _time.Advance(TimeSpan.FromSeconds(1));
        var (after, _) = Resets().Issue(FakeDirectory.Josh, PortalSession, emailProven: true, correctAnswers: 0);
        Assert.Null(Resets().Claim(fresh, PortalSession));
        Assert.NotNull(Resets().Claim(after, PortalSession));
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 5240));
    }

    [Fact]
    public async Task Two_uses_of_the_same_token_at_once_never_both_pass()
    {
        var (token, _) = Resets().Issue(FakeDirectory.Josh, PortalSession, emailProven: true, correctAnswers: 0);
        var brokers = Enumerable.Range(0, 4).Select(_ => Resets()).ToList();
        var attempts = brokers.Concat(brokers).Concat(brokers).ToList();
        using var start = new Barrier(attempts.Count);

        var claimed = await Task.WhenAll(attempts.Select(broker => Task.Factory.StartNew(
            () =>
            {
                start.SignalAndWait(TestContext.Current.CancellationToken);
                return broker.Claim(token, PortalSession) is not null;
            },
            TestContext.Current.CancellationToken,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default)));

        Assert.Single(claimed, passed => passed);
        Assert.Empty(Directory.GetFiles(_folder.Path, "*.tmp"));
    }

    [Fact]
    public void A_list_that_cant_be_read_refuses_and_a_damaged_one_refuses_everything_issued_before()
    {
        var issued = _time.GetUtcNow();
        var expires = issued.AddMinutes(30);
        Assert.True(List().TryClaim("used", issued, expires));

        using (new FileStream(ListPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.False(List().TryClaim("fresh", issued, expires));
        }

        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5235);
        Assert.False(List().TryClaim("used", issued, expires));
        Assert.True(List().TryClaim("fresh", issued, expires));

        File.WriteAllBytes(ListPath, [1, 2, 3, 4]);
        _time.Advance(TimeSpan.FromMinutes(1));
        var cutoff = _time.GetUtcNow();
        Assert.False(List().TryClaim("older", issued, expires));
        // Issued in the very second the list turned out damaged: it may have been used already, so it's refused too.
        Assert.False(List().TryClaim("same-second", cutoff, expires));
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(List().TryClaim("newer", _time.GetUtcNow(), expires));
        // The cutoff was kept with the new list.
        Assert.False(List().TryClaim("older-still", issued, expires));
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 5236);
    }

    [Fact]
    public void Expired_entries_are_dropped_and_a_full_list_refuses_new_uses()
    {
        var issued = _time.GetUtcNow();
        Assert.True(List(capacity: 2).TryClaim("short", issued, issued.AddMinutes(10)));
        Assert.True(List(capacity: 2).TryClaim("long", issued, issued.AddMinutes(30)));
        Assert.False(List(capacity: 2).TryClaim("more", issued, issued.AddMinutes(30)));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 5238);

        _time.Advance(TimeSpan.FromMinutes(11));

        Assert.True(List(capacity: 2).TryClaim("more", issued, issued.AddMinutes(30)));
        Assert.False(List(capacity: 2).TryClaim("long", issued, issued.AddMinutes(30)));
        using (var stored = JsonDocument.Parse(File.ReadAllBytes(ListPath).AsMemory(1)))
        {
            Assert.Equal(2, stored.RootElement.GetProperty("Used").EnumerateObject().Count());
        }

        // A claim that waited for the lock past its token's expiry: that token's use was just pruned, so it must be refused
        // rather than recorded again.
        Assert.False(List(capacity: 3).TryClaim("short", issued, issued.AddMinutes(10)));
    }
}
public class DirectoryTextTests
{
    [Theory]
    [InlineData("josh", "josh")]
    [InlineData("  LOCAL\\josh ", "josh")]
    [InlineData("josh@example.com", "josh@example.com")]
    [InlineData("", null)]
    [InlineData("LOCAL\\", null)]
    [InlineData("a\\b\\c", null)]
    [InlineData("tab\tname", null)]
    public void Login_names_are_normalized(string input, string? expected)
    {
        Assert.Equal(expected, LoginName.Normalize(input));
    }

    [Fact]
    public void Filter_values_are_escaped()
    {
        Assert.Equal(@"a\2a\28b\29\5c\00", LdapFilter.Escape("a*(b)\\\0"));
    }

    [Theory]
    [InlineData("CN=Domain Users,CN=Users,DC=example,DC=test", "Domain Users")]
    [InlineData(@"CN=Smith\, Ann,OU=Staff,DC=example,DC=test", "Smith, Ann")]
    [InlineData(@"CN=Jos\C3\A9 Garc\C3\ADa,OU=Staff,DC=example,DC=test", "José García")]
    [InlineData("no-equals-sign", "no-equals-sign")]
    public void The_first_rdn_value_is_unescaped(string dn, string expected)
    {
        Assert.Equal(expected, DistinguishedNames.FirstValue(dn));
    }

    [Fact]
    public void Photos_become_data_urls_unless_too_large()
    {
        Assert.StartsWith("data:image/jpeg;base64,", PhotoData.ToDataUrl([0xFF, 0xD8, 0xFF]), StringComparison.Ordinal);
        Assert.StartsWith("data:image/png;base64,", PhotoData.ToDataUrl([0x89, 0x50, 0x4E, 0x47, 0x0D]), StringComparison.Ordinal);
        Assert.Null(PhotoData.ToDataUrl(new byte[PhotoData.MaxBytes + 1]));
        Assert.Null(PhotoData.ToDataUrl([]));
    }
}
