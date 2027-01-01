using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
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

    private IServiceProvider? _services;

    private IBrokerRequestHandler NewBroker(bool withStore = true, InMemoryPolicyFile? file = null) => TestBroker.Create(
        _directory, _time, logs: _logs, policyFile: file ?? _file, built: provider => _services = provider,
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

    private const string HomePort = """{ "ClientId": "homeport", "Name": "HomePort", "RedirectUris": [ "https://home.example.test/auth/callback" ], "AllowedGroups": [ "Family" ] }""";

    private async Task<SettingsUpdateResult> SaveAppsAsync(IBrokerRequestHandler broker, SessionRequest session, string clientsJson)
    {
        var section = (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, OidcClientsPolicy.SectionName)))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        var values = JsonElement.Parse($$"""{ "Clients": {{clientsJson}} }""");
        var response = await broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(session, OidcClientsPolicy.SectionName, section.Version, values));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SettingsUpdateResult>()!;
    }

    [Theory]
    [InlineData("\"RedirectUris\": [ \"https://*.example.test/cb\" ]", "Clients[0].RedirectUris")]
    [InlineData("\"RedirectUris\": [ \"http://home.example.test/cb\" ]", "Clients[0].RedirectUris")]
    [InlineData("\"RedirectUris\": [ \"https://home.example.test/cb#x\" ]", "Clients[0].RedirectUris")]
    [InlineData("\"RedirectUris\": [ \"/auth/callback\" ]", "Clients[0].RedirectUris")]
    [InlineData("\"RedirectUris\": []", "Clients[0].RedirectUris")]
    [InlineData("\"PostLogoutRedirectUris\": [ \"http://192.168.1.5/out\" ]", "Clients[0].PostLogoutRedirectUris")]
    [InlineData("\"BackchannelLogoutUri\": \"http://localhost/logout\"", "Clients[0].BackchannelLogoutUri")]
    [InlineData("\"AllowedGroups\": []", "Clients[0].AllowedGroups")]
    [InlineData("\"AllowedGroups\": [ \"everyone\", \"Family\" ]", "Clients[0].AllowedGroups")]
    [InlineData("\"AllowedScopes\": [ \"openid\", \"groups\" ]", "Clients[0].GroupClaimFilter")]
    [InlineData("\"AllowedScopes\": [ \"profile\" ]", "Clients[0].AllowedScopes")]
    [InlineData("\"ClientId\": \"home port\"", "Clients[0].ClientId")]
    public async Task An_app_with_a_bad_setting_is_refused_naming_it(string change, string field)
    {
        var broker = NewBroker();
        var client = JsonNode.Parse(HomePort)!.AsObject();
        foreach (var (name, value) in JsonNode.Parse("{" + change + "}")!.AsObject().ToList())
        {
            client[name] = value?.DeepClone();
        }

        var result = await SaveAppsAsync(broker, await broker.SignInAsync(_time), $"[ {client.ToJsonString()} ]");

        Assert.False(result.Saved);
        Assert.Contains(result.Errors, error => error.Field == field);
    }

    [Fact]
    public async Task Apps_are_saved_with_loopback_http_for_setup_and_audited_as_added_changed_and_removed()
    {
        var broker = NewBroker();
        var session = await broker.SignInAsync(_time);
        const string dev = """{ "ClientId": "grafana", "Name": "Grafana", "RedirectUris": [ "http://localhost:3000/login", "http://[::1]:3000/login" ], "AllowedGroups": [ "everyone" ], "AllowedScopes": [ "openid", "groups" ], "GroupClaimFilter": [ "Grafana-Admins" ] }""";

        Assert.True((await SaveAppsAsync(broker, session, $"[ {HomePort}, {dev} ]")).Saved);
        Assert.True((await SaveAppsAsync(broker, session, $"[ {HomePort.Replace("Family", "Parents", StringComparison.Ordinal)} ]")).Saved);

        Assert.Equal(2, EventIds.Count(id => id == 8410));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8411 && record.Message.Contains("AllowedGroups", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8412 && record.Message.Contains("grafana", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Redirect_uris_are_told_apart_exactly_case_included()
    {
        var broker = NewBroker();
        var session = await broker.SignInAsync(_time);
        var both = HomePort.Replace("\"https://home.example.test/auth/callback\"", "\"https://home.example.test/Callback\", \"https://home.example.test/callback\"", StringComparison.Ordinal);

        var saved = await SaveAppsAsync(broker, session, $"[ {both} ]");
        var clients = (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, OidcClientsPolicy.SectionName)))
            .PayloadAs<SettingsOverview>()!.Details.Single().Fields.Single(field => field.Key == "Clients");

        Assert.True(saved.Saved, string.Join(" ", saved.Errors.Select(error => error.Message)));
        Assert.Equal(SettingEditorKind.ExactText, clients.Fields!.Single(field => field.Key == "RedirectUris").Editor);
        Assert.Equal(SettingEditorKind.ExactText, clients.Fields!.Single(field => field.Key == "PostLogoutRedirectUris").Editor);
    }

    [Fact]
    public async Task Two_home_portals_or_two_apps_with_one_client_id_are_refused()
    {
        var broker = NewBroker();
        var session = await broker.SignInAsync(_time);
        var home = HomePort.Replace("\"Name\"", "\"HomePortal\": true, \"Name\"", StringComparison.Ordinal);

        var twoHomes = await SaveAppsAsync(broker, session, $"[ {home}, {home.Replace("homeport", "other", StringComparison.Ordinal)} ]");
        var sameId = await SaveAppsAsync(broker, session, $"[ {HomePort}, {HomePort.Replace("homeport", "HomePort", StringComparison.Ordinal)} ]");

        Assert.Contains(twoHomes.Errors, error => error.Field == "Clients[1].HomePortal");
        Assert.Contains(sameId.Errors, error => error.Field == "Clients[1].ClientId");
    }

    [Fact]
    public async Task A_new_secret_is_shown_once_and_only_its_hash_is_kept()
    {
        var broker = NewBroker();
        var session = await broker.SignInAsync(_time);
        Assert.True((await SaveAppsAsync(broker, session, $"[ {HomePort} ]")).Saved);

        var first = await broker.SendAsync(_time, OidcOperations.NewClientSecret, new OidcClientSecretRequest(session, "homeport"));
        var secret = first.PayloadAs<OidcClientSecretResult>()!.Secret;
        var file = _file.Read()!;
        var second = (await broker.SendAsync(_time, OidcOperations.NewClientSecret, new OidcClientSecretRequest(session, "homeport"))).PayloadAs<OidcClientSecretResult>()!.Secret;

        Assert.True(first.Success, first.ErrorMessage);
        Assert.Equal(32, Base64Url.DecodeFromChars(secret).Length);
        Assert.Contains(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret))), file, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, file, StringComparison.Ordinal);
        Assert.NotEqual(secret, second);
        Assert.DoesNotContain(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret))), _file.Read()!, StringComparison.Ordinal);
        Assert.Equal(2, EventIds.Count(id => id == 8413));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(secret, StringComparison.Ordinal) || record.Message.Contains(second, StringComparison.Ordinal));
        Assert.DoesNotContain(secret, first.PayloadAs<OidcClientSecretResult>()!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_empty_secret_hash_written_by_hand_makes_the_section_refused()
    {
        var file = new InMemoryPolicyFile($$"""{ "Admin": { "Group": "SHIP Admins" }, "OidcClients": { "Issuer": "{{Issuer}}", "Clients": [ {{HomePort.Replace("\"Name\"", "\"ClientSecretHash\": \"\", \"Name\"", StringComparison.Ordinal)}} ] } }""");

        Assert.Equal(OidcErrorCodes.NotConfigured, (await NewBroker(file: file).SendAsync(_time, OidcOperations.GetKeys, null)).ErrorCode);
    }

    [Fact]
    public async Task A_secret_hash_can_only_be_one_ship_made()
    {
        var broker = NewBroker();
        var session = await broker.SignInAsync(_time);
        var typed = HomePort.Replace("\"Name\"", $"\"ClientSecretHash\": \"{new string('a', 64)}\", \"Name\"", StringComparison.Ordinal);

        var saved = await SaveAppsAsync(broker, session, $"[ {typed} ]");
        var unknown = await broker.SendAsync(_time, OidcOperations.NewClientSecret, new OidcClientSecretRequest(session, "homeport"));
        _time.Advance(TimeSpan.FromMinutes(16));
        Assert.True((await SaveAppsAsync(broker, await broker.SignInAsync(_time), $"[ {HomePort} ]")).Saved);
        var stale = await broker.SendAsync(_time, OidcOperations.NewClientSecret, new OidcClientSecretRequest(session, "homeport"));

        Assert.Contains(saved.Errors, error => error.Field == "Clients[0].ClientSecretHash");
        Assert.Equal(OidcErrorCodes.UnknownClient, unknown.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
    }

    private string? _secret;

    private static readonly Guid JordanGuid = Guid.Parse("6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11");

    // A broker with HomePort registered (with a secret) and Jordan's objectGUID known, and Jordan signed in.
    private async Task<(IBrokerRequestHandler Broker, SessionRequest Session)> SignerAsync(string? client = null)
    {
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid });
        _directory.GroupMembers["Family"] = [FakeDirectory.Jordan.Sid];
        _directory.GroupSids["Family"] = "S-1-5-21-100-200-300-2001";
        var broker = NewBroker();
        var session = await broker.SignInAsync(_time);
        Assert.True((await SaveAppsAsync(broker, session, $"[ {client ?? HomePort} ]")).Saved);
        var clientId = JsonNode.Parse(client ?? HomePort)!["ClientId"]!.GetValue<string>();
        var secret = await broker.SendAsync(_time, OidcOperations.NewClientSecret, new OidcClientSecretRequest(session, clientId));
        Assert.True(secret.Success);
        _secret = secret.PayloadAs<OidcClientSecretResult>()!.Secret;
        return (broker, session);
    }

    private const string Callback = "https://home.example.test/auth/callback";

    private Task<BrokerResponse> SignAsync(
        IBrokerRequestHandler broker, SessionRequest session, string clientId = "homeport", long? maxAge = null, IReadOnlyList<string>? acr = null,
        string? hint = null, string redirectUri = Callback, IReadOnlyList<string>? scopes = null, long? signedInWithin = null) =>
        broker.SendAsync(_time, OidcOperations.SignIdToken, new OidcIdTokenRequest(session, clientId, redirectUri, scopes ?? ["openid"], "nonce-123", maxAge, acr, hint, signedInWithin));

    [Fact]
    public async Task A_session_that_doesnt_record_whose_it_is_signs_in_again_for_a_hint_and_is_never_judged()
    {
        var (broker, session) = await SignerAsync();
        var hint = (await SignAsync(broker, session)).PayloadAs<OidcIdTokenResult>()!.IdToken;
        var tickets = _services!.GetRequiredService<Ship.Broker.Core.Sessions.SessionTicketService>();
        // Issued for an account lookup that didn't give the objectGUID, like an older t1 ticket.
        var (ticket, _, _) = tickets.Issue(FakeDirectory.Jordan with { ObjectGuid = null }, TestBroker.PortalSession, "password");
        var unrecorded = new SessionRequest(ticket, TestBroker.PortalSession);
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false });

        Assert.Equal(OidcErrorCodes.LoginRequired, (await SignAsync(broker, unrecorded, hint: hint)).ErrorCode);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("unreadable")]
    public async Task A_group_that_cant_be_resolved_is_never_a_no_unless_another_group_says_yes(string trouble)
    {
        var app = HomePort.Replace("[ \"Family\" ]", "[ \"Family\", \"Gone\" ]", StringComparison.Ordinal);
        var (broker, session) = await SignerAsync(app);
        _directory.GroupMembers["Family"].Clear();
        // "missing" is what AD answers for a name no group has, and for one two groups share (the lookup wants exactly one).
        if (trouble == "unreadable")
        {
            _directory.GroupSids["Gone"] = "S-1-5-21-100-200-300-2002";
            _directory.FailGroupLookups = true;
        }

        Assert.Equal(OidcErrorCodes.TemporarilyUnavailable, (await SignAsync(broker, session)).ErrorCode);

        // A group that does resolve and has the person settles it, whatever the other one says.
        _directory.GroupMembers["Family"].Add(FakeDirectory.Jordan.Sid);
        Assert.True((await SignAsync(broker, session)).Success);

        // Every group resolves and none has the person: a definite no.
        _directory.FailGroupLookups = false;
        _directory.GroupSids["Gone"] = "S-1-5-21-100-200-300-2002";
        _directory.GroupMembers["Family"].Clear();
        Assert.Equal(OidcErrorCodes.AccessDenied, (await SignAsync(broker, session)).ErrorCode);
    }

    [Fact]
    public async Task An_account_status_that_cant_be_read_is_never_a_no()
    {
        var (broker, session) = await SignerAsync();
        var hint = (await SignAsync(broker, session)).PayloadAs<OidcIdTokenResult>()!.IdToken;
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false, StatusUnreadable = true });

        Assert.Equal(OidcErrorCodes.TemporarilyUnavailable, (await SignAsync(broker, session, hint: hint)).ErrorCode);
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false });
        Assert.Equal(OidcErrorCodes.AccessDenied, (await SignAsync(broker, session, hint: hint)).ErrorCode);
    }

    [Fact]
    public async Task A_hint_signed_with_a_retired_key_stops_working_when_the_key_retires_without_anyone_listing_keys()
    {
        var (broker, session) = await SignerAsync();
        var hint = (await SignAsync(broker, session)).PayloadAs<OidcIdTokenResult>()!.IdToken;
        Assert.True((await ChangeAsync(broker, OidcOperations.PrepareNextKey, session)).Success);
        _time.Advance(TimeSpan.FromDays(7));
        session = await broker.SignInAsync(_time);
        Assert.True((await ChangeAsync(broker, OidcOperations.SwitchKey, session)).Success);
        Assert.True((await SignAsync(broker, session, hint: hint)).Success, "the replaced key still verifies while it's published");

        _time.Advance(TimeSpan.FromHours(24));
        session = await broker.SignInAsync(_time);

        Assert.Equal(OidcErrorCodes.InvalidHint, (await SignAsync(broker, session, hint: hint)).ErrorCode);
    }

    [Fact]
    public async Task Signing_follows_the_renewal_rules_in_order_for_a_hint()
    {
        var (broker, session) = await SignerAsync();
        var hint = (await SignAsync(broker, session)).PayloadAs<OidcIdTokenResult>()!.IdToken;
        var forged = hint[..^4] + (hint.EndsWith("AAAA", StringComparison.Ordinal) ? "BBBB" : "AAAA");

        Assert.Equal(OidcErrorCodes.InvalidHint, (await SignAsync(broker, session, hint: forged)).ErrorCode);
        // A header whose alg is a lone surrogate: not valid UTF-16, so not a hint (never an error).
        var surrogate = Base64Url.EncodeToString(Encoding.UTF8.GetBytes("{\"alg\":\"\\ud800\",\"kid\":\"x\"}")) + hint[hint.IndexOf('.', StringComparison.Ordinal)..];
        Assert.Equal(OidcErrorCodes.InvalidHint, (await SignAsync(broker, session, hint: surrogate)).ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidHint, (await broker.SendAsync(_time, OidcOperations.CheckAuthorize, new OidcAuthorizeCheckRequest("homeport", Callback, ["openid"], surrogate))).ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidHint, (await SignAsync(broker, new SessionRequest("t2.none.x", TestBroker.PortalSession), hint: forged)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SignAsync(broker, new SessionRequest("t2.none.x", TestBroker.PortalSession), hint: hint)).ErrorCode);
        _time.Advance(TimeSpan.FromHours(1));
        Assert.True((await SignAsync(broker, session, hint: hint)).Success, "an expired hint is fine");

        // Someone else signed in to SHIP in this browser: login_required, and their account isn't judged for the app.
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Guid.NewGuid(), IsEnabled = true });
        var other = await broker.SignInAsync(_time);
        _directory.GroupMembers["Family"].Clear();
        Assert.Equal(OidcErrorCodes.LoginRequired, (await SignAsync(broker, other, hint: hint)).ErrorCode);
        Assert.Equal(OidcErrorCodes.AccessDenied, (await SignAsync(broker, other)).ErrorCode);

        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanGuid, IsEnabled = false });
        Assert.Equal(OidcErrorCodes.AccessDenied, (await SignAsync(broker, session, hint: hint)).ErrorCode);
    }

    [Fact]
    public async Task Signing_and_the_check_need_an_exact_redirect_uri_and_allowed_scopes()
    {
        var (broker, session) = await SignerAsync();

        Assert.Equal(OidcErrorCodes.InvalidRedirectUri, (await SignAsync(broker, session, redirectUri: Callback + "/")).ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidRedirectUri, (await SignAsync(broker, session, redirectUri: Callback.ToUpperInvariant())).ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidScope, (await SignAsync(broker, session, scopes: ["openid", "groups"])).ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidScope, (await SignAsync(broker, session, scopes: ["profile"])).ErrorCode);

        var hint = (await SignAsync(broker, session)).PayloadAs<OidcIdTokenResult>()!.IdToken;
        var check = await broker.SendAsync(_time, OidcOperations.CheckAuthorize, new OidcAuthorizeCheckRequest("homeport", Callback, ["openid", "email"], hint));
        Assert.Equal(("HomePort", JordanGuid.ToString("D")), (check.PayloadAs<OidcAuthorizeCheckResult>()!.Name, check.PayloadAs<OidcAuthorizeCheckResult>()!.HintSubject));
        Assert.Equal(OidcErrorCodes.UnknownClient, (await broker.SendAsync(_time, OidcOperations.CheckAuthorize, new OidcAuthorizeCheckRequest("nobody", Callback, ["openid"]))).ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidRedirectUri, (await broker.SendAsync(_time, OidcOperations.CheckAuthorize, new OidcAuthorizeCheckRequest("homeport", "https://evil.example/cb", ["openid"]))).ErrorCode);
    }

    [Fact]
    public async Task Client_secrets_are_checked_against_the_stored_hash()
    {
        await SignerAsync();
        var broker = NewBroker();

        var right = await broker.SendAsync(_time, OidcOperations.AuthenticateClient, new OidcClientAuthenticateRequest("homeport", _secret!));
        var wrong = await broker.SendAsync(_time, OidcOperations.AuthenticateClient, new OidcClientAuthenticateRequest("homeport", _secret! + "x"));
        var unknown = await broker.SendAsync(_time, OidcOperations.AuthenticateClient, new OidcClientAuthenticateRequest("nobody", _secret!));

        Assert.True(right.Success, right.ErrorMessage);
        Assert.Equal(OidcErrorCodes.InvalidClient, wrong.ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidClient, unknown.ErrorCode);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(_secret!, StringComparison.Ordinal));
    }

    // Saves the apps again with the directory feed on for HomePort (and its group filter, which the feed needs), keeping its secret.
    private async Task<SettingsUpdateResult> SetFeedAsync(IBrokerRequestHandler broker, SessionRequest session, bool on, bool withSecret = true)
    {
        var section = (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, OidcClientsPolicy.SectionName)))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        var clients = JsonNode.Parse(section.Fields.Single(field => field.Key == "Clients").Value!.Value.GetRawText())!.AsArray();
        var client = clients[0]!.AsObject();
        client["DirectoryFeed"] = on;
        client["GroupClaimFilter"] = new JsonArray("Family");
        if (!withSecret)
        {
            client.Remove("ClientSecretHash");
        }

        return await SaveAppsAsync(broker, session, clients.ToJsonString());
    }

    [Fact]
    public async Task The_directory_feed_is_off_until_an_admin_turns_it_on_and_ends_when_they_turn_it_off()
    {
        var (broker, session) = await SignerAsync();

        var off = await broker.SendAsync(_time, OidcOperations.AuthorizeFeed, new OidcFeedAuthorizeRequest("homeport", _secret!));
        var on = await SetFeedAsync(broker, session, true);
        var granted = await broker.SendAsync(_time, OidcOperations.AuthorizeFeed, new OidcFeedAuthorizeRequest("homeport", _secret!));
        var wrong = await broker.SendAsync(_time, OidcOperations.AuthorizeFeed, new OidcFeedAuthorizeRequest("homeport", _secret! + "x"));
        var unknown = await broker.SendAsync(_time, OidcOperations.AuthorizeFeed, new OidcFeedAuthorizeRequest("nobody", _secret!));
        var again = await SetFeedAsync(broker, session, false);
        var revoked = await broker.SendAsync(_time, OidcOperations.AuthorizeFeed, new OidcFeedAuthorizeRequest("homeport", _secret!));

        Assert.Equal(OidcErrorCodes.FeedNotAllowed, off.ErrorCode);
        Assert.Empty(on.Errors);
        Assert.True(granted.Success, granted.ErrorMessage);
        Assert.Equal("homeport", granted.PayloadAs<OidcFeedAuthorizeResult>()!.ClientId);
        Assert.Equal(43, granted.PayloadAs<OidcFeedAuthorizeResult>()!.Proof.Length);
        // A wrong secret or an unknown app is told nothing about the feed.
        Assert.Equal(OidcErrorCodes.InvalidClient, wrong.ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidClient, unknown.ErrorCode);
        Assert.Empty(again.Errors);
        Assert.Equal(OidcErrorCodes.FeedNotAllowed, revoked.ErrorCode);
        // Turning it on and off is in the audit log, naming the admin and never the secret or the proof.
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8451 && record.Message.Contains(" on ", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8451 && record.Message.Contains(" off ", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8452);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8453);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(_secret!, StringComparison.Ordinal) ||
            record.Message.Contains(granted.PayloadAs<OidcFeedAuthorizeResult>()!.Proof, StringComparison.Ordinal));
    }

    // Saves the apps again with session activity (C30) on or off for HomePort, keeping its secret.
    private async Task<SettingsUpdateResult> SetSessionActivityAsync(IBrokerRequestHandler broker, SessionRequest session, bool on, bool withSecret = true)
    {
        var section = (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, OidcClientsPolicy.SectionName)))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        var clients = JsonNode.Parse(section.Fields.Single(field => field.Key == "Clients").Value!.Value.GetRawText())!.AsArray();
        var client = clients[0]!.AsObject();
        client["SessionActivity"] = on;
        if (!withSecret)
        {
            client.Remove("ClientSecretHash");
        }

        return await SaveAppsAsync(broker, session, clients.ToJsonString());
    }

    [Fact]
    public async Task Session_activity_is_off_until_an_admin_turns_it_on_and_its_proof_stops_when_they_turn_it_off()
    {
        var (broker, session) = await SignerAsync();
        Task<BrokerResponse> Authorize(string? scope = OidcGrantScopes.SessionActivity, string? secret = null) =>
            broker.SendAsync(_time, OidcOperations.AuthorizeFeed, new OidcFeedAuthorizeRequest("homeport", secret ?? _secret!, scope));
        Task<BrokerResponse> Check(string proof, string client = "homeport") =>
            broker.SendAsync(_time, OidcOperations.CheckSessionActivity, new OidcSessionActivityCheckRequest(client, proof));

        var off = await Authorize();
        var on = await SetSessionActivityAsync(broker, session, true);
        var granted = await Authorize();
        var proof = granted.PayloadAs<OidcFeedAuthorizeResult>()!.Proof;
        var feedStillOff = await Authorize(scope: null);
        var otherScope = await Authorize(scope: "ship.everything");
        var wrong = await Authorize(secret: _secret + "x");
        var allowed = await Check(proof);
        var forged = await Check(new string('a', 43));
        var otherApp = await Check(proof, "nobody");
        var again = await SetSessionActivityAsync(broker, session, false);
        var revoked = await Check(proof);

        Assert.Equal(OidcErrorCodes.SessionActivityNotAllowed, off.ErrorCode);
        Assert.Empty(on.Errors);
        Assert.True(granted.Success, granted.ErrorMessage);
        // Its proof is not the feed's: turning one on never turns on the other.
        Assert.Equal(OidcErrorCodes.FeedNotAllowed, feedStillOff.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, otherScope.ErrorCode);
        Assert.Equal(OidcErrorCodes.InvalidClient, wrong.ErrorCode);
        Assert.True(allowed.Success, allowed.ErrorMessage);
        Assert.Equal(OidcErrorCodes.InvalidProof, forged.ErrorCode);
        Assert.False(otherApp.Success);
        Assert.Empty(again.Errors);
        Assert.Equal(OidcErrorCodes.SessionActivityNotAllowed, revoked.ErrorCode);
        // Turning it on and off is in the audit log, naming the admin and never the secret or the proof.
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8460 && record.Message.Contains(" on ", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8460 && record.Message.Contains(" off ", StringComparison.Ordinal));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(_secret!, StringComparison.Ordinal) ||
            record.Message.Contains(proof, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Session_activity_needs_the_apps_client_secret()
    {
        var (broker, session) = await SignerAsync();

        var saved = await SetSessionActivityAsync(broker, session, true, withSecret: false);

        Assert.Contains(saved.Errors, error => error.Message.Contains("keep SHIP sign-ins alive", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_directory_feed_read_needs_the_brokers_proof_and_stops_when_the_feed_is_turned_off()
    {
        var (broker, session) = await SignerAsync();
        await SetFeedAsync(broker, session, true);
        var proof = (await broker.SendAsync(_time, OidcOperations.AuthorizeFeed, new OidcFeedAuthorizeRequest("homeport", _secret!))).PayloadAs<OidcFeedAuthorizeResult>()!.Proof;
        Task<BrokerResponse> Read(string withProof, string client = "homeport") =>
            broker.SendAsync(_time, DirectoryFeedOperations.Snapshot, new DirectoryFeedRequest(client, withProof, null, null, 10));

        // With the proof the read gets as far as the directory (this broker has no feed source, so it can't read).
        var allowed = await Read(proof);
        var forged = await Read(new string('a', 43));
        var otherApp = await Read(proof, "nobody");
        await SetFeedAsync(broker, session, false);
        var off = await Read(proof);

        Assert.Equal(DirectoryFeedErrorCodes.Unreadable, allowed.ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.NotAllowed, forged.ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.NotAllowed, otherApp.ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.NotAllowed, off.ErrorCode);
    }

    [Fact]
    public async Task The_directory_feed_needs_a_client_secret_and_a_group_filter()
    {
        var (broker, session) = await SignerAsync();
        var noFilter = HomePort.Replace("\"Name\"", "\"DirectoryFeed\": true, \"Name\"", StringComparison.Ordinal);

        var withoutSecret = await SetFeedAsync(broker, session, true, withSecret: false);
        var withoutFilter = await SaveAppsAsync(broker, session, $"[ {noFilter} ]");

        Assert.Contains(withoutSecret.Errors, error => error.Field == "Clients[0].DirectoryFeed" && error.Message.Contains("secret", StringComparison.Ordinal));
        Assert.Contains(withoutFilter.Errors, error => error.Field == "Clients[0].DirectoryFeed" && error.Message.Contains("groups", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_id_token_is_built_and_signed_by_the_broker_with_a_fixed_header()
    {
        var (broker, session) = await SignerAsync();

        var response = await SignAsync(broker, session);

        Assert.True(response.Success, response.ErrorMessage);
        var token = response.PayloadAs<OidcIdTokenResult>()!;
        var parts = token.IdToken.Split('.');
        var key = Assert.Single((await KeysAsync(broker, _time)).Keys);
        Assert.Equal($$"""{"alg":"RS256","typ":"JWT","kid":"{{key.Kid}}"}""", Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[0])));
        var claims = JsonNode.Parse(Base64Url.DecodeFromChars(parts[1]))!.AsObject();
        Assert.Equal(Issuer, claims["iss"]!.GetValue<string>());
        Assert.Equal(JordanGuid.ToString("D"), claims["sub"]!.GetValue<string>());
        Assert.Equal("homeport", claims["aud"]!.GetValue<string>());
        Assert.Equal("nonce-123", claims["nonce"]!.GetValue<string>());
        Assert.Equal("pwd", claims["acr"]!.GetValue<string>());
        Assert.Equal(["pwd"], claims["amr"]!.AsArray().Select(value => value!.GetValue<string>()));
        Assert.Equal(300, claims["exp"]!.GetValue<long>() - claims["iat"]!.GetValue<long>());
        using var rsa = RSA.Create(new RSAParameters { Modulus = Base64Url.DecodeFromChars(key.N), Exponent = Base64Url.DecodeFromChars(key.E) });
        Assert.True(rsa.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Base64Url.DecodeFromChars(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Contains(8420, EventIds);
    }

    [Theory]
    [InlineData("claims")]
    [InlineData("header")]
    [InlineData("iss")]
    [InlineData("exp")]
    public async Task Signing_refuses_any_claim_or_header_the_portal_supplies(string extra)
    {
        var (broker, session) = await SignerAsync();
        var payload = JsonSerializer.SerializeToNode(new OidcIdTokenRequest(session, "homeport", Callback, ["openid"], "nonce-123"), ChannelProtocol.JsonOptions)!.AsObject();
        payload[extra] = extra is "claims" or "header" ? new JsonObject { ["sub"] = "someone-else", ["alg"] = "none" } : "https://evil.example";

        var response = await broker.SendAsync(_time, OidcOperations.SignIdToken, payload);

        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.DoesNotContain(8420, EventIds);
    }

    [Fact]
    public async Task Signing_needs_a_registered_app_with_a_secret_that_the_account_may_use()
    {
        var (broker, session) = await SignerAsync();

        Assert.Equal(OidcErrorCodes.UnknownClient, (await SignAsync(broker, session, "nobody")).ErrorCode);
        _directory.GroupMembers["Family"].Clear();
        Assert.Equal(OidcErrorCodes.AccessDenied, (await SignAsync(broker, session)).ErrorCode);
        _directory.BeforeMembershipCheck = () => throw new InvalidOperationException("The server is not operational.");
        Assert.Equal(OidcErrorCodes.TemporarilyUnavailable, (await SignAsync(broker, session)).ErrorCode);
        Assert.Contains(8421, EventIds);
    }

    [Fact]
    public async Task Signing_asks_for_a_new_sign_in_or_a_second_factor_when_the_app_needs_one()
    {
        var mfaApp = HomePort.Replace("\"Name\"", "\"RequireMfa\": true, \"Name\"", StringComparison.Ordinal);
        var (broker, session) = await SignerAsync(mfaApp);

        Assert.Equal(OidcErrorCodes.InteractionRequired, (await SignAsync(broker, session)).ErrorCode);
        _time.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(OidcErrorCodes.LoginRequired, (await SignAsync(broker, session, maxAge: 60)).ErrorCode);
    }

    // A session for Jordan that proved a second factor at mfaAt (an authenticator code), as the broker issues one.
    private SessionRequest MfaSession(DateTimeOffset signedInAt, DateTimeOffset mfaAt)
    {
        var tickets = _services!.GetRequiredService<Ship.Broker.Core.Sessions.SessionTicketService>();
        var account = FakeDirectory.Jordan with { ObjectGuid = JordanGuid };
        var (ticket, _, _) = tickets.Issue(account, TestBroker.PortalSession, "password", signedInAt, new Ship.Broker.Core.Sessions.SecondFactorProof(true, mfaAt));
        return new SessionRequest(ticket, TestBroker.PortalSession);
    }

    [Fact]
    public async Task A_second_factor_is_signed_as_acr_mfa_and_asked_for_by_acr_values_within_max_age()
    {
        var (broker, password) = await SignerAsync();
        _time.Advance(TimeSpan.FromMilliseconds(500));

        var asked = await SignAsync(broker, password, acr: ["mfa"]);
        var thisSecond = await SignAsync(broker, MfaSession(_time.GetUtcNow(), _time.GetUtcNow()), maxAge: 0);
        var fresh = await SignAsync(broker, MfaSession(_time.GetUtcNow(), _time.GetUtcNow()), maxAge: 1, acr: ["mfa"]);
        var staleFactor = await SignAsync(broker, MfaSession(_time.GetUtcNow(), _time.GetUtcNow() - TimeSpan.FromMinutes(10)), maxAge: 300, acr: ["mfa"]);

        Assert.Equal(OidcErrorCodes.InteractionRequired, asked.ErrorCode);
        Assert.Equal(OidcErrorCodes.LoginRequired, thisSecond.ErrorCode);
        Assert.True(fresh.Success, fresh.ErrorMessage);
        var claims = JsonNode.Parse(Base64Url.DecodeFromChars(fresh.PayloadAs<OidcIdTokenResult>()!.IdToken.Split('.')[1]))!;
        Assert.Equal("mfa", claims["acr"]!.GetValue<string>());
        Assert.Equal(["pwd", "otp", "mfa"], claims["amr"]!.AsArray().Select(value => value!.GetValue<string>()));
        Assert.Equal(OidcErrorCodes.InteractionRequired, staleFactor.ErrorCode);
    }

    [Fact]
    public async Task Every_id_token_carries_auth_time_and_a_microsoft_second_factor_shows_as_mfa()
    {
        var (broker, _) = await SignerAsync();
        var tickets = _services!.GetRequiredService<Ship.Broker.Core.Sessions.SessionTicketService>();
        var account = FakeDirectory.Jordan with { ObjectGuid = JordanGuid };
        var now = _time.GetUtcNow();
        SessionRequest Session(DateTimeOffset? signedInAt, Ship.Broker.Core.Sessions.SecondFactorProof? second = null) =>
            new(tickets.Issue(account, TestBroker.PortalSession, "entra", signedInAt, second).Ticket, TestBroker.PortalSession);

        // Entra did the second factor itself (amr mfa): no code from SHIP, and still pwd and mfa, acr mfa and an auth_time.
        var entraMfa = await SignAsync(broker, Session(now, new Ship.Broker.Core.Sessions.SecondFactorProof(false, now)));
        // Entra didn't say when the person signed in: no token, rather than one with an invented time.
        var unknownTime = await SignAsync(broker, Session(null));

        Assert.True(entraMfa.Success, entraMfa.ErrorMessage);
        var claims = JsonNode.Parse(Base64Url.DecodeFromChars(entraMfa.PayloadAs<OidcIdTokenResult>()!.IdToken.Split('.')[1]))!;
        Assert.Equal("mfa", claims["acr"]!.GetValue<string>());
        Assert.Equal(["pwd", "mfa"], claims["amr"]!.AsArray().Select(value => value!.GetValue<string>()));
        Assert.Equal(now.ToUnixTimeSeconds(), claims["auth_time"]!.GetValue<long>());
        Assert.Equal(OidcErrorCodes.LoginRequired, unknownTime.ErrorCode);
    }

    [Fact]
    public async Task A_demanded_new_sign_in_is_judged_by_its_first_proof_too_not_only_by_when_the_code_finished_it()
    {
        var (broker, _) = await SignerAsync();
        _time.Advance(TimeSpan.FromMinutes(5));
        var tickets = _services!.GetRequiredService<Ship.Broker.Core.Sessions.SessionTicketService>();
        var account = FakeDirectory.Jordan with { ObjectGuid = JordanGuid };
        var now = _time.GetUtcNow();
        SessionRequest Session(DateTimeOffset firstProof) => new(
            tickets.Issue(account, TestBroker.PortalSession, "entra", firstProof, new Ship.Broker.Core.Sessions.SecondFactorProof(true, now), finishedAt: now).Ticket,
            TestBroker.PortalSession);

        // Microsoft's sign-in was 90 seconds ago, the app asked 20 seconds ago, and the code was entered just now: the code's
        // time is newer than the demand, the Microsoft sign-in is not.
        var beforeTheDemand = Session(now - TimeSpan.FromSeconds(90));
        var afterTheDemand = Session(now - TimeSpan.FromSeconds(10));

        Assert.Equal(OidcErrorCodes.LoginRequired, (await SignAsync(broker, beforeTheDemand, maxAge: 20, signedInWithin: 20)).ErrorCode);
        Assert.True((await SignAsync(broker, afterTheDemand, maxAge: 20, signedInWithin: 20)).Success);
        Assert.True((await SignAsync(broker, beforeTheDemand, maxAge: 20, signedInWithin: 120)).Success);
        // Without a demand (an ordinary max_age) the finished sign-in's time is what counts, as before.
        Assert.True((await SignAsync(broker, beforeTheDemand, maxAge: 20)).Success);
        Assert.Equal(OidcErrorCodes.LoginRequired, (await SignAsync(broker, beforeTheDemand, signedInWithin: 20)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SignAsync(broker, afterTheDemand, signedInWithin: -1)).ErrorCode);
    }

    [Fact]
    public async Task Signing_reads_the_accounts_state_now_and_refuses_an_expired_or_unreadable_one()
    {
        var (broker, session) = await SignerAsync();

        _directory.EntraStates[FakeDirectory.Jordan.Sid] = FakeDirectory.OrdinaryState with { AccountExpires = _time.GetUtcNow() };
        Assert.Equal(OidcErrorCodes.AccessDenied, (await SignAsync(broker, session)).ErrorCode);
        _directory.EntraStates[FakeDirectory.Jordan.Sid] = FakeDirectory.OrdinaryState with { MustChangePassword = true };
        Assert.Equal(OidcErrorCodes.LoginRequired, (await SignAsync(broker, session)).ErrorCode);
        _directory.EntraStates[FakeDirectory.Jordan.Sid] = null;
        Assert.Equal(OidcErrorCodes.TemporarilyUnavailable, (await SignAsync(broker, session)).ErrorCode);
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
