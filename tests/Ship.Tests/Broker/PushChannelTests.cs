using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

public sealed class PushChannelTests : IDisposable
{
    private const string Topic = "jordan-codes-7f3k2q9x";
    private const string NtfyToken = "tk_abcdefghijklmnopqrstuvwxyz012";
    private const string PushoverToken = "azGDORePK8gMaC0QOYAMyEEuzJnyUi";
    private const string PushoverUser = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG";
    private const string TelegramToken = "123456789:AAE-fakeBotTokenForTestsOnly_0123";
    private const string GotifyToken = "AKsd8-L2mqz.abc";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakePush _push = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Recovery:Enabled"] = "true",
        ["Recovery:AllowedOus:0"] = "CN=Users,DC=example,DC=test",
        ["Recovery:EmailCode"] = "Optional",
        ["Recovery:PushCode"] = "Optional",
        ["PushChannels:NtfyEnabled"] = "true",
        ["PushChannels:NtfyServer"] = "https://ntfy.example.test/",
        ["PushChannels:GotifyEnabled"] = "true",
        ["PushChannels:GotifyServer"] = "https://gotify.example.test",
        ["PushChannels:PushoverEnabled"] = "true",
        ["PushChannels:TelegramEnabled"] = "true",
        ["PushChannels:SignalEnabled"] = "true",
        ["PushChannels:SignalServer"] = "https://signal.example.test",
        ["PushChannels:SignalNumber"] = "+15550001111",
    };

    private TimeSpan _floor = TimeSpan.Zero;
    private IBrokerRequestHandler? _broker;
    private IServiceProvider? _services;

    public PushChannelTests()
    {
        _directory.Add("1200", "domain.admin", "admin@personal.example", adminCount: 1);
        _directory.Add("1204", "no.email", null);
        _directory.Add("1205", "elsewhere", "elsewhere@personal.example", container: "OU=Elsewhere,DC=example,DC=test");
        var servers = new PushChannelsPolicy { NtfyServer = "https://ntfy.example.test" };
        _push.Tokens[PushChannelKind.Ntfy].Save(NtfyToken, PushSecrets.Endpoint(PushChannelKind.Ntfy, servers));
        _push.Tokens[PushChannelKind.Pushover].Save(PushoverToken, PushSecrets.Endpoint(PushChannelKind.Pushover, servers));
        _push.Tokens[PushChannelKind.Telegram].Save(TelegramToken, PushSecrets.Endpoint(PushChannelKind.Telegram, servers));
    }

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory,
        _time,
        _floor,
        _policy,
        services =>
        {
            services.AddSingleton<IBrokerMailer>(_mailer);
            _push.Register(services);
        },
        _logs,
        built: provider => _services = provider);

    public void Dispose() => _push.Dispose();

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<PushChannelStatus> ConfirmAsync(SessionRequest session, PushChannelKind kind, string address)
    {
        var sent = await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, kind.ToString(), address));
        Assert.True(sent.Success, sent.ErrorMessage);
        var confirmed = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, kind.ToString(), address, FakePush.CodeIn(await _push.NextAsync())));
        Assert.True(confirmed.Success, confirmed.ErrorMessage);
        return confirmed.PayloadAs<PushChannelStatus>()!;
    }

    private async Task JordanConfirmsNtfyAsync() => await ConfirmAsync(await Broker.SignInAsync(_time), PushChannelKind.Ntfy, Topic);

    private Task<BrokerResponse> StartAsync(string username, string? via = RecoveryCodeVia.Push) =>
        SendAsync(RecoveryOperations.Start, new RecoveryStartRequest(username, TestBroker.PortalSession, via));

    private Task<BrokerResponse> VerifyAsync(string username, string code, string? via = RecoveryCodeVia.Push) =>
        SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest(username, code, TestBroker.PortalSession, via));

    [Fact]
    public async Task Each_channel_gets_the_request_its_api_expects_and_nothing_secret_is_logged()
    {
        var session = await Broker.SignInAsync(_time);

        foreach (var (kind, address) in new[]
        {
            (PushChannelKind.Ntfy, Topic), (PushChannelKind.Gotify, GotifyToken), (PushChannelKind.Pushover, PushoverUser),
            (PushChannelKind.Telegram, "-100123456789"), (PushChannelKind.Signal, "+1 (555) 222-3333"),
        })
        {
            var sent = await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, kind.ToString(), address));
            Assert.True(sent.Success, sent.ErrorMessage);
            var call = await _push.NextAsync();
            var code = FakePush.CodeIn(call);
            Assert.Equal(8, code.Length);
            Assert.Equal(HttpMethod.Post, call.Method);
            Assert.Equal("close", call.Headers["Connection"]);
            switch (kind)
            {
                case PushChannelKind.Ntfy:
                    Assert.Equal($"https://ntfy.example.test/{Topic}", call.Uri.ToString());
                    Assert.Equal("text/plain", call.ContentType);
                    Assert.Equal("Bearer " + NtfyToken, call.Headers["Authorization"]);
                    Assert.Equal("Confirm SHIP notifications", call.Headers["Title"]);
                    Assert.Equal("high", call.Headers["Priority"]);
                    Assert.Contains("jordan.langley", call.Body, StringComparison.Ordinal);
                    break;
                case PushChannelKind.Gotify:
                    Assert.Equal("https://gotify.example.test/message", call.Uri.ToString());
                    Assert.Equal(GotifyToken, call.Headers["X-Gotify-Key"]);
                    using (var json = JsonDocument.Parse(call.Body))
                    {
                        Assert.Equal("Confirm SHIP notifications", json.RootElement.GetProperty("title").GetString());
                        Assert.Contains(code, json.RootElement.GetProperty("message").GetString(), StringComparison.Ordinal);
                        Assert.Equal(8, json.RootElement.GetProperty("priority").GetInt32());
                    }

                    break;
                case PushChannelKind.Pushover:
                    Assert.Equal("https://api.pushover.net/1/messages.json", call.Uri.ToString());
                    Assert.Equal("application/x-www-form-urlencoded", call.ContentType);
                    var form = System.Web.HttpUtility.ParseQueryString(call.Body);
                    Assert.Equal(PushoverToken, form["token"]);
                    Assert.Equal(PushoverUser, form["user"]);
                    Assert.Contains(code, form["message"], StringComparison.Ordinal);
                    break;
                case PushChannelKind.Telegram:
                    Assert.Equal($"https://api.telegram.org/bot{TelegramToken}/sendMessage", call.Uri.ToString());
                    using (var json = JsonDocument.Parse(call.Body))
                    {
                        Assert.Equal(-100123456789, json.RootElement.GetProperty("chat_id").GetInt64());
                        Assert.Contains(code, json.RootElement.GetProperty("text").GetString(), StringComparison.Ordinal);
                    }

                    break;
                default:
                    Assert.Equal("https://signal.example.test/v2/send", call.Uri.ToString());
                    using (var json = JsonDocument.Parse(call.Body))
                    {
                        Assert.Equal("+15550001111", json.RootElement.GetProperty("number").GetString());
                        Assert.Equal("+15552223333", Assert.Single(json.RootElement.GetProperty("recipients").EnumerateArray()).GetString());
                    }

                    break;
            }
        }

        var logged = string.Join("\n", _logs.GetSnapshot().Select(record => record.Message));
        Assert.Equal(5, _logs.GetSnapshot().Count(record => record.Id.Id == 6400));
        foreach (var secret in new[] { Topic, GotifyToken, PushoverUser, PushoverToken, TelegramToken, NtfyToken, "+15552223333" })
        {
            Assert.DoesNotContain(secret, logged, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_destination_counts_only_after_its_code_comes_back_and_is_sealed_to_the_account()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.True((await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Ntfy", Topic))).Success);
        var code = FakePush.CodeIn(await _push.NextAsync());

        var otherTopic = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, "Ntfy", "someone-elses-topic", code));
        var wrong = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, "Ntfy", Topic, "00000000"));
        Assert.Equal(PushChannelErrorCodes.InvalidCode, otherTopic.ErrorCode);
        Assert.Equal(PushChannelErrorCodes.InvalidCode, wrong.ErrorCode);
        Assert.Empty(_push.Destinations);

        var confirmed = await SendAsync(PushChannelOperations.Confirm, new PushConfirmRequest(session, "Ntfy", Topic, code));
        Assert.True(confirmed.Success, confirmed.ErrorMessage);
        var status = confirmed.PayloadAs<PushChannelStatus>()!;
        Assert.Equal("ntfy", status.Current!.Name);
        Assert.Equal("jor…", status.Current.Shown);
        Assert.DoesNotContain(Topic, confirmed.Payload!.Value.GetRawText(), StringComparison.Ordinal);
        var stored = _push.Destinations[FakeDirectory.Jordan.Sid];
        Assert.DoesNotContain(Topic, stored, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6403);

        // Copied onto another account, it doesn't open: that account has no destination SHIP will use.
        var jane = _directory.Add("1300", "jane.copy", "jane@personal.example");
        _push.Destinations[jane.Sid] = stored;
        var janeSession = await Broker.SignInAsync(_time, "jane.copy");
        var mine = (await SendAsync(PushChannelOperations.Mine, janeSession)).PayloadAs<PushChannelStatus>()!;
        Assert.Null(mine.Current);
        Assert.True(mine.Unreadable);
    }

    [Fact]
    public async Task Changes_need_a_recent_sign_in_a_valid_destination_and_a_channel_that_is_on()
    {
        _policy["PushChannels:TelegramEnabled"] = "false";
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(PushChannelErrorCodes.InvalidAddress, (await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Ntfy", "short"))).ErrorCode);
        Assert.Equal(PushChannelErrorCodes.InvalidAddress, (await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Ntfy", "../../admin/topic"))).ErrorCode);
        Assert.Equal(PushChannelErrorCodes.Unavailable, (await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Telegram", "12345"))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "1", Topic))).ErrorCode);

        _time.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(PushChannelErrorCodes.ReauthenticationRequired, (await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Ntfy", Topic))).ErrorCode);
        Assert.Equal(PushChannelErrorCodes.ReauthenticationRequired, (await SendAsync(PushChannelOperations.Remove, session)).ErrorCode);
        Assert.Equal(0, await _push.CountAfterSettlingAsync());
    }

    [Fact]
    public async Task A_code_that_the_service_refuses_is_reported_and_dropped()
    {
        _push.Status = HttpStatusCode.Unauthorized;
        var session = await Broker.SignInAsync(_time);

        var sent = await SendAsync(PushChannelOperations.SendCode, new PushCodeRequest(session, "Pushover", PushoverUser));

        Assert.Equal(PushChannelErrorCodes.SendFailed, sent.ErrorCode);
        Assert.Single(_push.Calls);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6402 && record.Message.Contains("answered 401", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Recovery_sends_the_code_to_the_confirmed_channel_and_it_leads_to_a_reset_with_a_notice_there()
    {
        await JordanConfirmsNtfyAsync();

        var started = await StartAsync("jordan.langley");
        Assert.True(started.Success, started.ErrorMessage);
        Assert.True(started.PayloadAs<RecoveryStartResult>()!.PushOffered);
        var call = await _push.NextAsync();
        Assert.Equal("Password reset code", call.Headers["Title"]);
        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("jordan.langley", "00000000")).ErrorCode);

        var verified = await VerifyAsync("jordan.langley", FakePush.CodeIn(call));
        Assert.True(verified.Success, verified.ErrorMessage);
        var token = verified.PayloadAs<RecoveryVerifyResult>()!.ResetToken;
        Assert.NotNull(token);

        var reset = await SendAsync(RecoveryOperations.Reset, new RecoveryResetRequest(token, TestBroker.PortalSession, "Brand-New-Secret-42"));
        Assert.True(reset.Success, reset.ErrorMessage);
        var notice = await _push.NextAsync();
        Assert.Equal("Your password was reset", notice.Headers["Title"]);
        Assert.Contains("a code sent to the account's push channel", notice.Body, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6413);
    }

    [Fact]
    public async Task A_push_code_stops_working_once_its_destination_is_removed()
    {
        var session = await Broker.SignInAsync(_time);
        await ConfirmAsync(session, PushChannelKind.Ntfy, Topic);
        Assert.True((await StartAsync("jordan.langley")).Success);
        var code = FakePush.CodeIn(await _push.NextAsync());

        Assert.True((await SendAsync(PushChannelOperations.Remove, session)).Success);
        var verified = await VerifyAsync("jordan.langley", code);

        Assert.Equal(RecoveryErrorCodes.InvalidCode, verified.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6414 && record.Message.Contains("no usable push channel", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_destination_is_only_sent_to_the_server_it_was_confirmed_on()
    {
        _ = Broker;
        var sender = _services!.GetRequiredService<PushSender>();
        var elsewhere = PushSecrets.Endpoint(PushChannelKind.Gotify, new PushChannelsPolicy { GotifyServer = "https://gotify.elsewhere.test" });

        var refused = await Assert.ThrowsAsync<PushSendException>(() => sender.SendAsync(
            new PushDestination(PushChannelKind.Gotify, GotifyToken, _time.GetUtcNow(), elsewhere), new PushMessage("Test", "Hello"), TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<PushSendException>(() => sender.SendAsync(
            new PushDestination(PushChannelKind.Gotify, GotifyToken, _time.GetUtcNow()), new PushMessage("Test", "Hello"), TestContext.Current.CancellationToken));

        Assert.True(refused.Permanent);
        Assert.Empty(_push.Calls);
    }

    [Theory]
    [InlineData("nobody.here")]
    [InlineData("no.email")]
    [InlineData("elsewhere")]
    [InlineData("domain.admin")]
    public async Task Starting_by_push_answers_every_account_alike_and_only_sends_to_a_confirmed_channel(string username)
    {
        await JordanConfirmsNtfyAsync();
        var eligible = await StartAsync("jordan.langley");
        await _push.NextAsync();

        var response = await StartAsync(username);

        Assert.True(response.Success);
        Assert.Equal(eligible.Payload!.Value.GetRawText(), response.Payload!.Value.GetRawText());
        Assert.Equal(2, await _push.CountAfterSettlingAsync(2));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6411 && record.Message.Contains(username, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync(username, "12345678")).ErrorCode);
    }

    [Fact]
    public async Task A_destination_that_cant_be_read_answers_like_none_and_every_push_start_takes_the_minimum_time()
    {
        _floor = TimeSpan.FromSeconds(3.5);
        await JordanConfirmsNtfyAsync();
        _push.FailReads = true;

        var unreadable = StartAsync("jordan.langley");
        var unknown = StartAsync("nobody.here");
        var done = await TestBroker.AdvanceUntilDoneAsync(_time, _floor * 2, unreadable, unknown);

        Assert.All(done, elapsed => Assert.True(elapsed >= _floor));
        Assert.Equal((await unknown).Payload!.Value.GetRawText(), (await unreadable).Payload!.Value.GetRawText());
        Assert.Equal(1, await _push.CountAfterSettlingAsync(1));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6406);
    }

    [Fact]
    public async Task An_emailed_code_is_no_push_code()
    {
        await JordanConfirmsNtfyAsync();
        Assert.True((await StartAsync("jordan.langley", RecoveryCodeVia.Email)).Success);
        var emailed = FakeMailer.CodeIn(await NextCodeMailAsync());

        Assert.Equal(RecoveryErrorCodes.InvalidCode, (await VerifyAsync("jordan.langley", emailed)).ErrorCode);
        Assert.True((await VerifyAsync("jordan.langley", emailed, RecoveryCodeVia.Email)).Success);
    }

    [Fact]
    public async Task After_the_email_code_a_profile_that_needs_both_asks_for_the_push_code()
    {
        _policy["Recovery:EmailCode"] = "Required";
        _policy["Recovery:PushCode"] = "Required";
        await JordanConfirmsNtfyAsync();
        Assert.True((await StartAsync("jordan.langley", RecoveryCodeVia.Email)).Success);

        var afterEmail = await VerifyAsync("jordan.langley", FakeMailer.CodeIn(await NextCodeMailAsync()), RecoveryCodeVia.Email);
        Assert.True(afterEmail.Success, afterEmail.ErrorMessage);
        var step = afterEmail.PayloadAs<RecoveryVerifyResult>()!;
        Assert.True(step.PushNeeded);
        Assert.Null(step.ResetToken);

        Assert.True((await StartAsync("jordan.langley")).Success);
        var done = await VerifyAsync("jordan.langley", FakePush.CodeIn(await _push.NextAsync()));
        Assert.NotNull(done.PayloadAs<RecoveryVerifyResult>()!.ResetToken);
    }

    [Fact]
    public async Task Security_notices_go_to_the_push_channel_too()
    {
        await JordanConfirmsNtfyAsync();
        await _push.CountAfterSettlingAsync();
        var before = _push.Calls.Count;

        await _services!.GetRequiredService<SecurityNoticeSender>().SendAsync(
            new SecurityNotice(SecurityEvent.PasswordChanged, FakeDirectory.Jordan.Sid, "jordan.langley", _time.GetUtcNow(), "203.0.113.7"), TestContext.Current.CancellationToken);

        Assert.Equal(before + 1, _push.Calls.Count);
        var call = _push.Calls.Last();
        Assert.Equal("Your password was changed", call.Headers["Title"]);
        Assert.Contains("203.0.113.7", call.Body, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6420);
    }

    [Theory]
    [InlineData("0123456789", "123456789")]
    [InlineData(" 00042 ", "42")]
    [InlineData("-000100123456789", "-100123456789")]
    [InlineData("-0", "0")]
    public void Telegram_chat_ids_are_kept_in_one_decimal_form(string typed, string kept)
    {
        Assert.Equal(kept, PushDestinationRules.Normalize(PushChannelKind.Telegram, typed));
    }

    [Fact]
    public async Task A_security_notice_goes_to_push_without_waiting_for_the_email_retries()
    {
        await JordanConfirmsNtfyAsync();
        await _push.CountAfterSettlingAsync();
        _mailer.Failure = new IOException("The mail server is down.");
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var sending = _services!.GetRequiredService<SecurityNoticeSender>().SendAsync(
            new SecurityNotice(SecurityEvent.PasswordChanged, FakeDirectory.Jordan.Sid, "jordan.langley", _time.GetUtcNow(), "203.0.113.7"), stop.Token);

        // The clock doesn't move, so the email's retries (1 and 5 minutes) never come: the push notice can't wait for them.
        Assert.Equal("Your password was changed", (await _push.NextAsync()).Headers["Title"]);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
    }

    // The confirmation notice for the new channel goes by mail first; recovery codes come after it.
    private async Task<BrokerMail> NextCodeMailAsync()
    {
        while (true)
        {
            var mail = await _mailer.NextAsync();
            if (FakeMailer.CodeIn(mail).Length == 8)
            {
                return mail;
            }
        }
    }
}
