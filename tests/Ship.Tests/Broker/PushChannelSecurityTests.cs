using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>The push channels' tokens in Settings, and which servers the broker may send to.</summary>
public sealed class PushChannelSecurityTests : IDisposable
{
    private const string Token = "tk_settingsTokenValue0123456789";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakePush _push = new();
    private readonly InMemoryPolicyFile _file = new("""{ "Admin": { "Group": "SHIP Admins" } }""");
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, logs: _logs, policyFile: _file, services: _push.Register);

    public void Dispose() => _push.Dispose();

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<SettingsSection> SectionAsync(SessionRequest session, string section = PushChannelsPolicy.SectionName)
    {
        var response = await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session, section));
        Assert.True(response.Success, response.ErrorMessage);
        return Assert.Single(response.PayloadAs<SettingsOverview>()!.Details);
    }

    private Task<SettingsUpdateResult> SaveAsync(SessionRequest session, object values, params SettingSecretChange[] secrets) =>
        SaveSectionAsync(session, PushChannelsPolicy.SectionName, values, secrets);

    private async Task<SettingsUpdateResult> SaveSectionAsync(SessionRequest session, string section, object values, params SettingSecretChange[] secrets)
    {
        var version = (await SectionAsync(session, section)).Version;
        var response = await SendAsync(SettingsOperations.Update,
            new SettingsUpdateRequest(session, section, version, JsonSerializer.SerializeToElement(values), secrets));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SettingsUpdateResult>()!;
    }

    [Fact]
    public async Task Push_destinations_never_share_the_attribute_authenticators_or_answers_are_kept_in()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Authenticator": { "Attribute": "extensionAttribute10" }, "SecurityQuestions": { "Attribute": "extensionAttribute11" } }""");
        var session = await Broker.SignInAsync(_time);

        foreach (var taken in new[] { "extensionAttribute10", "EXTENSIONATTRIBUTE11" })
        {
            var refused = await SaveAsync(session, new Dictionary<string, object?> { ["Storage"] = "DirectoryAttribute", ["Attribute"] = taken });
            Assert.Equal(["Attribute"], refused.Errors.Select(error => error.Field));
        }

        Assert.Empty((await SaveAsync(session, new Dictionary<string, object?> { ["Storage"] = "DirectoryAttribute", ["Attribute"] = "extensionAttribute12" })).Errors);

        // And the other way round, once push destinations are there.
        var authenticator = await SaveSectionAsync(session, "Authenticator", new Dictionary<string, object?> { ["Attribute"] = "extensionAttribute12" });
        var questions = await SaveSectionAsync(session, "SecurityQuestions", new Dictionary<string, object?> { ["Attribute"] = "ExtensionAttribute12" });
        Assert.Equal(["Attribute"], authenticator.Errors.Select(error => error.Field));
        Assert.Equal(["Attribute"], questions.Errors.Select(error => error.Field));
    }

    [Fact]
    public async Task A_destination_is_never_written_to_the_authenticator_attribute_even_when_policy_json_says_so()
    {
        _file.Write("""
            { "Admin": { "Group": "SHIP Admins" }, "Authenticator": { "Attribute": "extensionAttribute10" },
              "PushChannels": { "Storage": "DirectoryAttribute", "Attribute": "extensionAttribute10", "GotifyEnabled": true, "GotifyServer": "https://gotify.example.test" } }
            """);
        var session = await Broker.SignInAsync(_time);
        Assert.True((await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Gotify", "AKsd8-L2mqz.abc"))).Success);

        var confirmed = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, "Gotify", "AKsd8-L2mqz.abc", FakePush.CodeIn(await _push.NextAsync())));

        Assert.Equal(PushChannelErrorCodes.NotSaved, confirmed.ErrorCode);
        Assert.DoesNotContain(_directory.AuthenticatorWrites, write => write.Contains("extensionAttribute10", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Pushover_or_Telegram_tokens_cant_be_cleared_while_the_channel_stays_on()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.Empty((await SaveAsync(session, new Dictionary<string, object?> { ["TelegramEnabled"] = true },
            new SettingSecretChange("TelegramToken", "123456789:AAE-fakeBotTokenForTestsOnly_0123"))).Errors);

        var cleared = await SaveAsync(session, new Dictionary<string, object?> { ["TelegramEnabled"] = true }, new SettingSecretChange("TelegramToken", null));
        Assert.Equal(["TelegramToken"], cleared.Errors.Select(error => error.Field));
        Assert.NotNull(_push.Tokens[PushChannelKind.Telegram].Password);

        Assert.Empty((await SaveAsync(session, new Dictionary<string, object?> { ["TelegramEnabled"] = false }, new SettingSecretChange("TelegramToken", null))).Errors);
        Assert.Null(_push.Tokens[PushChannelKind.Telegram].Password);
    }

    [Fact]
    public async Task A_token_file_that_cant_be_read_is_reported_as_a_failed_send()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "PushChannels": { "NtfyEnabled": true, "NtfyServer": "https://ntfy.example.test" } }""");
        _push.Tokens[PushChannelKind.Ntfy].Save(Token, PushSecrets.Endpoint(PushChannelKind.Ntfy, new PushChannelsPolicy { NtfyServer = "https://ntfy.example.test" }));
        _push.Tokens[PushChannelKind.Ntfy].FailLoads = true;
        var session = await Broker.SignInAsync(_time);

        var sent = await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Ntfy", "a-long-enough-topic"));
        var again = await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Ntfy", "a-long-enough-topic"));

        Assert.Equal(PushChannelErrorCodes.SendFailed, sent.ErrorCode);
        // The code was taken back, so asking again isn't refused as too soon.
        Assert.Equal(PushChannelErrorCodes.SendFailed, again.ErrorCode);
        Assert.Empty(_push.Calls);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6424 && record.Message.Contains("CryptographicException", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6402);
        // Refused before any attempt, but still a send that didn't go out.
        var counters = (await Broker.SendAsync(_time, ObservabilityOperations.Counters, null)).PayloadAs<BrokerCounters>()!;
        Assert.Equal((0, 2), (counters.PushSent, counters.PushFailed));
    }

    [Fact]
    public async Task Tokens_are_write_only_tied_to_their_server_and_never_shown_or_logged()
    {
        var session = await Broker.SignInAsync(_time);

        var saved = await SaveAsync(session, new Dictionary<string, object?> { ["NtfyEnabled"] = true, ["NtfyServer"] = "https://ntfy.example.test" },
            new SettingSecretChange("NtfyToken", Token));
        Assert.Empty(saved.Errors);
        Assert.Equal(Token, _push.Tokens[PushChannelKind.Ntfy].Password);

        var section = await SectionAsync(session);
        var setting = section.Fields.Single(candidate => candidate.Key == "NtfyToken");
        Assert.True(setting.IsSet);
        Assert.Null(setting.Value);
        Assert.DoesNotContain(Token, JsonSerializer.Serialize(section), StringComparison.Ordinal);

        // A new server without entering the token again would send it there.
        var moved = await SaveAsync(session, new Dictionary<string, object?> { ["NtfyEnabled"] = true, ["NtfyServer"] = "https://evil.example.test" });
        Assert.Equal(["NtfyToken"], moved.Errors.Select(error => error.Field));

        var badShape = await SaveAsync(session, new Dictionary<string, object?> { ["TelegramEnabled"] = true }, new SettingSecretChange("TelegramToken", "not a token/../x"));
        Assert.Equal(["TelegramToken"], badShape.Errors.Select(error => error.Field));
        var missing = await SaveAsync(session, new Dictionary<string, object?> { ["NtfyEnabled"] = true, ["NtfyServer"] = "https://ntfy.example.test", ["PushoverEnabled"] = true });
        Assert.Equal(["PushoverToken"], missing.Errors.Select(error => error.Field));

        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(Token, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_token_saved_for_another_server_is_held_back()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "PushChannels": { "NtfyEnabled": true, "NtfyServer": "https://elsewhere.example.test" } }""");
        _push.Tokens[PushChannelKind.Ntfy].Save(Token, PushSecrets.Endpoint(PushChannelKind.Ntfy, new PushChannelsPolicy { NtfyServer = "https://ntfy.example.test" }));
        var session = await Broker.SignInAsync(_time);

        var sent = await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Ntfy", "a-long-enough-topic"));

        Assert.Equal(PushChannelErrorCodes.SendFailed, sent.ErrorCode);
        Assert.Empty(_push.Calls);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6422);
    }

    [Fact]
    public async Task A_destination_or_code_from_one_server_is_not_used_after_the_server_changes()
    {
        const string Before = """{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true, "EmailCode": "Off", "PushCode": "Required" }, "PushChannels": { "GotifyEnabled": true, "GotifyServer": "https://gotify.example.test" } }""";
        _file.Write(Before);
        var session = await Broker.SignInAsync(_time);
        Assert.True((await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Gotify", "AKsd8-L2mqz.abc"))).Success);
        var confirmed = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, "Gotify", "AKsd8-L2mqz.abc", FakePush.CodeIn(await _push.NextAsync())));
        Assert.NotNull(confirmed.PayloadAs<PushChannelStatus>()!.Current);
        Assert.True((await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Gotify", "AKsd8-other.token"))).Success);
        var pending = FakePush.CodeIn(await _push.NextAsync());

        _file.Edit(Before.Replace("gotify.example.test", "gotify.elsewhere.test", StringComparison.Ordinal));
        var mine = (await SendAsync(PushChannelOperations.Mine, session)).PayloadAs<PushChannelStatus>()!;
        var stale = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, "Gotify", "AKsd8-other.token", pending));
        var started = await SendAsync(RecoveryOperations.Start, new RecoveryStartRequest("jordan.langley", TestBroker.PortalSession, RecoveryCodeVia.Push));

        Assert.Null(mine.Current);
        Assert.True(mine.Unreadable);
        Assert.Equal(PushChannelErrorCodes.InvalidCode, stale.ErrorCode);
        Assert.True(started.Success);
        Assert.Equal(2, await _push.CountAfterSettlingAsync(2));
        Assert.DoesNotContain(_push.Calls, call => call.Uri.Host == "gotify.elsewhere.test");
    }

    [Fact]
    public async Task A_destination_on_a_channel_that_was_turned_off_is_shown_as_needing_set_up_again()
    {
        const string Before = """{ "Admin": { "Group": "SHIP Admins" }, "PushChannels": { "NtfyEnabled": true, "GotifyEnabled": true, "GotifyServer": "https://gotify.example.test" } }""";
        _file.Write(Before);
        var session = await Broker.SignInAsync(_time);
        Assert.True((await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Gotify", "AKsd8-L2mqz.abc"))).Success);
        var confirmed = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, "Gotify", "AKsd8-L2mqz.abc", FakePush.CodeIn(await _push.NextAsync())));
        Assert.NotNull(confirmed.PayloadAs<PushChannelStatus>()!.Current);

        _file.Edit(Before.Replace("\"GotifyEnabled\": true", "\"GotifyEnabled\": false", StringComparison.Ordinal));
        var mine = (await SendAsync(PushChannelOperations.Mine, session)).PayloadAs<PushChannelStatus>()!;

        Assert.True(mine.Enabled);
        Assert.Null(mine.Current);
        Assert.True(mine.Unreadable);
    }

    [Fact]
    public void Token_fingerprints_tell_paths_apart_by_case()
    {
        Assert.NotEqual(
            PushSecrets.Endpoint(PushChannelKind.Ntfy, new PushChannelsPolicy { NtfyServer = "https://NTFY.example.test/TeamA" }),
            PushSecrets.Endpoint(PushChannelKind.Ntfy, new PushChannelsPolicy { NtfyServer = "https://ntfy.example.test/teama" }));
        Assert.Equal(
            PushSecrets.Endpoint(PushChannelKind.Ntfy, new PushChannelsPolicy { NtfyServer = "https://NTFY.example.test/TeamA/" }),
            PushSecrets.Endpoint(PushChannelKind.Ntfy, new PushChannelsPolicy { NtfyServer = "https://ntfy.example.test/TeamA" }));
    }

    [Theory]
    [InlineData("https://ntfy.sh", false, true)]
    [InlineData("https://ntfy.example.com/base/", false, true)]
    [InlineData("http://ntfy.example.com", false, false)]
    [InlineData("http://10.0.0.5:8080", false, false)]
    [InlineData("http://10.0.0.5:8080", true, true)]
    [InlineData("https://192.168.1.20", false, false)]
    [InlineData("https://192.168.1.20", true, true)]
    [InlineData("http://8.8.8.8", true, false)]
    [InlineData("https://127.0.0.1", true, false)]
    [InlineData("https://localhost:8443", true, false)]
    [InlineData("https://169.254.169.254", true, false)]
    [InlineData("https://[::1]", true, false)]
    [InlineData("https://[fe80::1]", true, false)]
    [InlineData("https://[::ffff:127.0.0.1]", true, false)]
    [InlineData("https://user:pass@ntfy.example.com", false, false)]
    [InlineData("https://ntfy.example.com/?x=1", false, false)]
    [InlineData("ftp://ntfy.example.com", false, false)]
    [InlineData("ntfy.example.com", false, false)]
    public void Server_addresses_are_https_and_never_internal_unless_a_private_network_is_allowed(string url, bool allowPrivate, bool accepted)
    {
        Assert.Equal(accepted, PushServerAddress.Problem(url, allowPrivate) is null);
    }

    [Theory]
    [InlineData("93.184.216.34", false, true, true)]
    [InlineData("93.184.216.34", true, false, false)]
    [InlineData("10.1.2.3", false, true, false)]
    [InlineData("10.1.2.3", true, false, true)]
    [InlineData("172.20.0.1", true, true, true)]
    [InlineData("100.64.0.1", false, true, false)]
    [InlineData("127.0.0.1", true, true, false)]
    [InlineData("0.0.0.0", true, true, false)]
    [InlineData("169.254.169.254", true, true, false)]
    [InlineData("224.0.0.1", true, true, false)]
    [InlineData("::1", true, true, false)]
    [InlineData("fd00::1", true, true, true)]
    [InlineData("fd00::1", false, true, false)]
    [InlineData("::ffff:169.254.169.254", true, true, false)]
    [InlineData("64:ff9b::7f00:1", true, true, false)]
    [InlineData("2002:7f00:1::", true, true, false)]
    [InlineData("2606:4700::1111", false, true, true)]
    [InlineData("64:ff9b::808:808", false, true, true)]
    [InlineData("64:ff9b:1::a00:1", true, true, false)]
    [InlineData("100::1", true, true, false)]
    [InlineData("2001::1", true, true, false)]
    [InlineData("2001:db8::1", true, true, false)]
    [InlineData("3fff::1", true, true, false)]
    [InlineData("::a00:1", true, true, false)]
    public void Connections_only_go_to_allowed_addresses(string address, bool allowPrivate, bool https, bool allowed)
    {
        Assert.Equal(allowed, PushServerAddress.IsAllowed(IPAddress.Parse(address), allowPrivate, https));
    }

    [Theory]
    [InlineData("http://127.0.0.1:9/topic", true)]
    [InlineData("http://localhost:9/topic", true)]
    [InlineData("https://169.254.169.254/latest/meta-data", true)]
    [InlineData("http://10.255.255.1:9/topic", false)]
    public async Task The_real_connection_refuses_internal_addresses_before_connecting(string url, bool allowPrivate)
    {
        using var http = new PushHttp();
        using var request = new HttpRequestMessage(HttpMethod.Post, url);
        request.Options.Set(PushHttp.AllowPrivateNetwork, allowPrivate);

        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => http.SendAsync(request, TestContext.Current.CancellationToken));

        Assert.IsType<PushSendException>(failure.InnerException);
    }
}
