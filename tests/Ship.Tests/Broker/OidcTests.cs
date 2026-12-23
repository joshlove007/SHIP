using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>SHIP as an OpenID Connect provider, on the broker: the signing key, its rotation, and direct LDAP mode refusing it.</summary>
public class OidcTests
{
    private const string Issuer = "https://ship.example.test";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeOidcKeyStore _store = new();
    private readonly InMemoryPolicyFile _file = new($$"""{ "Admin": { "Group": "SHIP Admins" }, "OidcClients": { "Issuer": "{{Issuer}}" } }""");

    private IBrokerRequestHandler NewBroker(bool withStore = true, InMemoryPolicyFile? file = null) => TestBroker.Create(
        _directory, _time, logs: _logs, policyFile: file ?? _file,
        services: services =>
        {
            if (withStore)
            {
                services.AddSingleton<IOidcKeyStore>(_store);
            }
        });

    private static async Task<OidcKeySet> KeysAsync(IBrokerRequestHandler broker, TimeProvider time)
    {
        var response = await broker.SendAsync(time, OidcOperations.GetKeys, null);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<OidcKeySet>()!;
    }

    private Task<BrokerResponse> ChangeAsync(IBrokerRequestHandler broker, string operation, SessionRequest session) =>
        broker.SendAsync(_time, operation, new OidcAdminRequest(session));

    private IEnumerable<int> EventIds => _logs.GetSnapshot().Select(record => record.Id.Id);

    [Fact]
    public async Task The_first_key_is_made_once_and_a_second_start_uses_it_again()
    {
        var first = await KeysAsync(NewBroker(), _time);
        var again = await KeysAsync(NewBroker(), _time);

        var key = Assert.Single(first.Keys);
        Assert.Equal(Issuer, first.Issuer);
        Assert.Equal(OidcKeyStatus.Current, key.Status);
        Assert.Equal(key.Kid, Assert.Single(again.Keys).Kid);
        Assert.Equal(1, _store.Created);
        Assert.Single(EventIds, id => id == 8400);
    }

    [Fact]
    public async Task A_key_is_an_rsa_3072_public_key_whose_kid_is_its_rfc_7638_thumbprint()
    {
        var key = Assert.Single((await KeysAsync(NewBroker(), _time)).Keys);

        var canonical = $$"""{"e":"{{key.E}}","kty":"RSA","n":"{{key.N}}"}""";
        Assert.Equal(Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))), key.Kid);
        Assert.Equal(384, Base64Url.DecodeFromChars(key.N).Length);
        Assert.Equal("AQAB", key.E);

        // The thumbprint for RFC 7638's own example key (§3.1).
        using var example = RSA.Create(new RSAParameters
        {
            Modulus = Base64Url.DecodeFromChars("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"),
            Exponent = Base64Url.DecodeFromChars("AQAB"),
        });
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", OidcKeyRing.PublicJwk(example).Kid);
    }

    [Fact]
    public async Task Rotation_announces_the_next_key_switches_after_the_wait_and_retires_the_old_one_later()
    {
        var broker = NewBroker();
        var original = Assert.Single((await KeysAsync(broker, _time)).Keys).Kid;
        var session = await broker.SignInAsync(_time);

        Assert.Equal(OidcErrorCodes.KeyChangeRefused, (await ChangeAsync(broker, OidcOperations.SwitchKey, session)).ErrorCode);
        var prepared = await ChangeAsync(broker, OidcOperations.PrepareNextKey, session);
        Assert.True(prepared.Success, prepared.ErrorMessage);
        var next = prepared.PayloadAs<OidcKeyChangeResult>()!.Key;
        Assert.Equal(OidcKeyStatus.Next, next.Status);
        Assert.Equal(_time.GetUtcNow() + TimeSpan.FromDays(7), next.SwitchableAt);
        Assert.Equal(new[] { (original, OidcKeyStatus.Current), (next.Kid, OidcKeyStatus.Next) }, (await KeysAsync(broker, _time)).Keys.Select(key => (key.Kid, key.Status)).ToArray());

        // One announced key at a time, and no switch before apps had the wait to pin it.
        Assert.Equal(OidcErrorCodes.KeyChangeRefused, (await ChangeAsync(broker, OidcOperations.PrepareNextKey, session)).ErrorCode);
        _time.Advance(TimeSpan.FromDays(7) - TimeSpan.FromMinutes(1));
        session = await broker.SignInAsync(_time);
        Assert.Equal(OidcErrorCodes.KeyChangeRefused, (await ChangeAsync(broker, OidcOperations.SwitchKey, session)).ErrorCode);
        _time.Advance(TimeSpan.FromMinutes(1));

        var switched = await ChangeAsync(broker, OidcOperations.SwitchKey, session);
        Assert.True(switched.Success, switched.ErrorMessage);
        var keys = (await KeysAsync(broker, _time)).Keys;
        Assert.Equal(new[] { (next.Kid, OidcKeyStatus.Current), (original, OidcKeyStatus.Retiring) }, keys.Select(key => (key.Kid, key.Status)).ToArray());
        Assert.Equal(_time.GetUtcNow() + TimeSpan.FromHours(24), keys[1].PublishedUntil);

        _time.Advance(TimeSpan.FromHours(24));
        Assert.Equal(next.Kid, Assert.Single((await KeysAsync(broker, _time)).Keys).Kid);
        Assert.Single(_store.Names);
        Assert.Contains(8401, EventIds);
        Assert.Contains(8402, EventIds);
        Assert.Contains(8403, EventIds);
    }

    [Fact]
    public async Task Key_changes_need_an_admin_who_signed_in_recently()
    {
        var broker = NewBroker();
        var session = await broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await ChangeAsync(broker, OidcOperations.PrepareNextKey, session)).ErrorCode);
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        Assert.Equal(AdminErrorCodes.NotAdmin, (await ChangeAsync(broker, OidcOperations.PrepareNextKey, await broker.SignInAsync(_time))).ErrorCode);
        Assert.Equal(0, _store.Created);
    }

    [Fact]
    public async Task No_key_is_made_until_the_issuer_is_set()
    {
        var broker = NewBroker(file: new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }"""));

        var response = await broker.SendAsync(_time, OidcOperations.GetKeys, null);

        Assert.Equal(OidcErrorCodes.NotConfigured, response.ErrorCode);
        Assert.Equal(0, _store.Created);
    }

    [Fact]
    public async Task A_key_missing_from_the_store_is_replaced_and_said_so_and_an_announced_key_takes_over_first()
    {
        var broker = NewBroker();
        var original = Assert.Single((await KeysAsync(broker, _time)).Keys).Kid;
        var next = (await ChangeAsync(broker, OidcOperations.PrepareNextKey, await broker.SignInAsync(_time))).PayloadAs<OidcKeyChangeResult>()!.Key.Kid;
        _store.DeleteKey("test key 1");

        var afterLoss = (await KeysAsync(NewBroker(), _time)).Keys;
        Assert.Equal(next, Assert.Single(afterLoss).Kid);
        Assert.Equal(OidcKeyStatus.Current, afterLoss[0].Status);

        _store.DeleteKey("test key 2");
        var fresh = Assert.Single((await KeysAsync(NewBroker(), _time)).Keys);
        Assert.NotEqual(original, fresh.Kid);
        Assert.NotEqual(next, fresh.Kid);
        Assert.Equal(2, EventIds.Count(id => id == 8404));
    }

    [Fact]
    public async Task A_key_whose_thumbprint_isnt_the_one_listed_is_never_replaced()
    {
        var kid = Assert.Single((await KeysAsync(NewBroker(), _time)).Keys).Kid;
        _store.State = _store.State!.Replace(kid, "not-" + kid, StringComparison.Ordinal);

        var response = await NewBroker().SendAsync(_time, OidcOperations.GetKeys, null);

        Assert.Equal(OidcErrorCodes.KeyUnavailable, response.ErrorCode);
        Assert.Equal(1, _store.Created);
        Assert.Contains("not-" + kid, _store.State, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Preparing_a_key_retires_replaced_ones_whose_time_is_up_first()
    {
        var broker = NewBroker();
        await KeysAsync(broker, _time);
        for (var i = 0; i < 8; i++)
        {
            var session = await broker.SignInAsync(_time);
            Assert.True((await ChangeAsync(broker, OidcOperations.PrepareNextKey, session)).Success);
            _time.Advance(TimeSpan.FromDays(7));
            session = await broker.SignInAsync(_time);
            Assert.True((await ChangeAsync(broker, OidcOperations.SwitchKey, session)).Success);
        }

        Assert.True(_store.Names.Count <= 2);
    }

    [Fact]
    public async Task A_key_list_that_cant_be_read_is_never_replaced_and_nothing_is_published()
    {
        _store.State = """{ "version": 1, "keys": [] }""";
        Assert.Equal(OidcErrorCodes.KeyUnavailable, (await NewBroker().SendAsync(_time, OidcOperations.GetKeys, null)).ErrorCode);
        _store.State = "{ not json";
        var damaged = await NewBroker().SendAsync(_time, OidcOperations.GetKeys, null);
        _store.State = null;
        _store.Unreadable = true;
        var unreadable = await NewBroker().SendAsync(_time, OidcOperations.GetKeys, null);

        Assert.Equal(OidcErrorCodes.KeyUnavailable, damaged.ErrorCode);
        Assert.Equal(OidcErrorCodes.KeyUnavailable, unreadable.ErrorCode);
        Assert.Equal(0, _store.Created);
        Assert.Contains(8405, EventIds);
    }

    [Fact]
    public async Task A_key_list_that_cant_be_saved_isnt_retried_on_every_request()
    {
        _store.FailWrites = true;
        var broker = NewBroker();

        Assert.Equal(OidcErrorCodes.KeyUnavailable, (await broker.SendAsync(_time, OidcOperations.GetKeys, null)).ErrorCode);
        Assert.Equal(OidcErrorCodes.KeyUnavailable, (await broker.SendAsync(_time, OidcOperations.GetKeys, null)).ErrorCode);
        Assert.Equal(1, _store.Created);
        Assert.Empty(_store.Names);

        _store.FailWrites = false;
        _time.Advance(TimeSpan.FromSeconds(30));
        Assert.Single((await KeysAsync(broker, _time)).Keys);
        Assert.Equal(2, _store.Created);
    }

    [Fact]
    public async Task A_problem_after_recovering_from_one_is_logged_again()
    {
        await KeysAsync(NewBroker(), _time);
        var broker = NewBroker();
        _store.Unreadable = true;
        Assert.Equal(OidcErrorCodes.KeyUnavailable, (await broker.SendAsync(_time, OidcOperations.GetKeys, null)).ErrorCode);

        _store.Unreadable = false;
        _time.Advance(TimeSpan.FromSeconds(30));
        await KeysAsync(broker, _time);
        _store.FailWrites = true;
        Assert.Equal(OidcErrorCodes.KeyUnavailable, (await ChangeAsync(broker, OidcOperations.PrepareNextKey, await broker.SignInAsync(_time))).ErrorCode);

        Assert.Equal(2, EventIds.Count(id => id == 8405));
    }

    [Fact]
    public async Task Direct_ldap_mode_refuses_the_provider_and_says_why_in_settings()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        var broker = NewBroker(withStore: false, file: file);
        var session = await broker.SignInAsync(_time);

        var keys = await broker.SendAsync(_time, OidcOperations.GetKeys, null);
        var change = await ChangeAsync(broker, OidcOperations.PrepareNextKey, session);
        var section = (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, OidcClientsPolicy.SectionName)))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        var saved = (await broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(
            session, OidcClientsPolicy.SectionName, section.Version, JsonSerializer.SerializeToElement(new { Issuer }))))
            .PayloadAs<SettingsUpdateResult>()!;

        Assert.Equal(OidcErrorCodes.Unavailable, keys.ErrorCode);
        Assert.Equal(OidcErrorCodes.Unavailable, change.ErrorCode);
        Assert.Equal(OidcClientsCheck.DirectLdapMessage, section.Warning);
        Assert.False(saved.Saved);
        Assert.Equal(OidcClientsCheck.DirectLdapMessage, Assert.Single(saved.Errors).Message);
        Assert.Equal("""{ "Admin": { "Group": "SHIP Admins" } }""", file.Read());
        Assert.Contains(8414, EventIds);
    }

    [Theory]
    [InlineData("https://ship.example.com", true)]
    [InlineData("https://ship.example.com:8443", true)]
    [InlineData("http://localhost:8080", true)]
    [InlineData("https://ship.example.com/", false)]
    [InlineData("https://Ship.example.com", false)]
    [InlineData("https://ship.example.com:443", false)]
    [InlineData("https://ship.example.com/ship", false)]
    [InlineData("http://ship.example.com", false)]
    [InlineData("ship.example.com", false)]
    public void The_issuer_is_written_exactly_one_way(string issuer, bool valid) =>
        Assert.Equal(valid, OidcUris.IssuerProblem(issuer) is null);
}
