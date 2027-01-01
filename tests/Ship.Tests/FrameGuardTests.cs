using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;

namespace Ship.Tests;

/// <summary>
/// Dock 1.6 A26 on the server: in a frame, a sensitive change is sent only with the page's click guard having passed for the
/// click behind it, one pass per click; every operation is either sensitive or known not to be; and no guarded control in
/// SHIP's pages is autofocused.
/// </summary>
public partial class FrameGuardTests
{
    private readonly FakeTimeProvider _time = new(DateTimeOffset.Parse("2026-12-31T12:00:00Z", System.Globalization.CultureInfo.InvariantCulture));

    private sealed class Counts : IBrokerRequestHandler
    {
        public List<string> Sent { get; } = [];

        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            lock (Sent)
            {
                Sent.Add(request.Operation!);
            }

            return Task.FromResult(BrokerResponse.Ok(request.Id, new AuthenticatorStepUpResult(DateTimeOffset.UnixEpoch)));
        }
    }

    // Refuses the first request of each operation for want of a confirm, then does what it's asked.
    private sealed class AsksFirst : IBrokerRequestHandler
    {
        public List<string> Sent { get; } = [];

        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            lock (Sent)
            {
                Sent.Add(request.Operation!);
                return Task.FromResult(Sent.Count == 1
                    ? BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Confirm it's you.")
                    : BrokerResponse.Ok(request.Id, new AuthenticatorStepUpResult(DateTimeOffset.UnixEpoch)));
            }
        }
    }

    [Fact]
    public async Task After_confirm_its_you_the_host_and_the_pass_are_checked_again_before_the_change_is_sent_again()
    {
        async Task<(string? Error, int Sent)> RunAsync(Func<FrameGuard, Task> whileTheDialogIsOpen, Func<FramedGrant, bool> allowed, FramedGrant? required = null)
        {
            var broker = new AsksFirst();
            var hub = new BrokerHub(TimeProvider.System, NullLogger<BrokerHub>.Instance);
            hub.AttachLocal(broker, new BrokerHello(ChannelProtocol.Version, "1.0.0", "DC1", "example.com"));
            var client = new BrokerClient(hub, null!, null!);
            FramedGrant? asked = null;
            var guard = new FrameGuard(_time, grant =>
            {
                asked = grant;
                return Task.FromResult(allowed(grant));
            });
            guard.Start(framed: true);
            var confirm = new ConfirmOnRefusal();
            confirm.Ask = async () =>
            {
                await whileTheDialogIsOpen(guard);
                return InlineConfirmResult.Confirmed;
            };
            guard.Passed(visible: true, spared: false);
            using (confirm.Enter())
            using (guard.Enter())
            {
                if (required is { } grant)
                {
                    guard.Require(grant);
                }

                var result = await SendAsync(client, AdminOperations.ResetPassword);
                Assert.Equal(required ?? FramedGrant.Framing, asked ?? required ?? FramedGrant.Framing);
                return (result.ErrorCode, broker.Sent.Count);
            }
        }

        // The grant taken away while the dialog was open: not sent again.
        var revoked = true;
        Assert.Equal((FrameGuard.HostLost, 1), await RunAsync(_ => Task.CompletedTask, grant => !revoked, FramedGrant.Console));
        revoked = false;
        Assert.Equal(((string?)null, 2), await RunAsync(_ => Task.CompletedTask, grant => !revoked, FramedGrant.Console));

        // A dangerous change asks for everything again, not just framing.
        Assert.Equal((FrameGuard.HostLost, 1), await RunAsync(_ => Task.CompletedTask, grant => grant != FramedGrant.Everything, FramedGrant.Everything));

        // A dialog left open past the click's pass: not sent. The dialog's own Confirm is another click, and its pass
        // was that click's, not this one's.
        Assert.Equal((FrameGuard.HostLost, 1), await RunAsync(guard =>
        {
            _time.Advance(FrameGuard.Lifetime + TimeSpan.FromSeconds(1));
            guard.Passed(visible: true, spared: true);
            return Task.CompletedTask;
        }, _ => true));
    }

    private static (BrokerClient Client, Counts Broker) Client()
    {
        var broker = new Counts();
        var hub = new BrokerHub(TimeProvider.System, NullLogger<BrokerHub>.Instance);
        hub.AttachLocal(broker, new BrokerHello(ChannelProtocol.Version, "1.0.0", "DC1", "example.com"));
        return (new BrokerClient(hub, null!, null!), broker);
    }

    private static Task<BrokerResult<AuthenticatorStepUpResult>> SendAsync(BrokerClient client, string operation) =>
        client.CallAsync<AuthenticatorStepUpResult>(operation, null, TestContext.Current.CancellationToken);

    // One inbound activity of the page: a click, or a call from its script.
    private static async Task<T> EnterAsync<T>(FrameGuard guard, Func<Task<T>> work)
    {
        using (guard.Enter())
        {
            return await work();
        }
    }

    // The same, with the clock moving on while a change waits for a pass that doesn't come.
    private async Task<T> ActivityAsync<T>(FrameGuard guard, Func<Task<T>> work)
    {
        var running = EnterAsync(guard, work);
        while (!running.IsCompleted)
        {
            _time.Advance(FrameGuard.Wait);
            await Task.Delay(1, TestContext.Current.CancellationToken);
        }

        return await running;
    }

    private static IEnumerable<string> AllOperations() =>
        typeof(BrokerOperations).Assembly.GetTypes()
            .Where(type => type is { IsAbstract: true, IsSealed: true } && type.Name.EndsWith("Operations", StringComparison.Ordinal))
            .SelectMany(type => type.GetFields(BindingFlags.Public | BindingFlags.Static))
            .Where(field => field is { IsLiteral: true } && field.FieldType == typeof(string))
            .Select(field => (string)field.GetRawConstantValue()!)
            .Distinct(StringComparer.Ordinal);

    [Fact]
    public void Every_operation_is_either_a_sensitive_submit_or_known_not_to_be()
    {
        var all = AllOperations().ToList();

        Assert.True(all.Count > 150, $"{all.Count}");
        Assert.Empty(FramedOperations.Sensitive.Intersect(FramedOperations.NotSensitive));
        Assert.Equal(all.Order(StringComparer.Ordinal), FramedOperations.Sensitive.Union(FramedOperations.NotSensitive).Order(StringComparer.Ordinal));
        Assert.All(FramedOperations.Sensitive, operation => Assert.True(FramedOperations.IsSensitive(operation)));
        Assert.True(FramedOperations.IsSensitive("admin.something.new"), "a new operation is guarded until someone says otherwise");
    }

    [Fact]
    public async Task Framed_every_sensitive_operation_needs_a_pass_and_each_pass_is_for_one_click()
    {
        var (client, broker) = Client();
        var guard = new FrameGuard(_time);
        guard.Start(framed: true);

        foreach (var operation in FramedOperations.Sensitive)
        {
            var refused = await ActivityAsync(guard, () => SendAsync(client, operation));
            Assert.Equal(FrameGuard.Refused, refused.ErrorCode);

            guard.Passed(visible: true, spared: false);
            var sent = await ActivityAsync(guard, () => SendAsync(client, operation));
            Assert.True(sent.Value is not null, $"{operation}: {sent.ErrorMessage}");
        }

        // Only the ones with a pass reached the broker.
        Assert.Equal(FramedOperations.Sensitive.Order(StringComparer.Ordinal), broker.Sent.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task A_run_in_chunks_goes_on_its_plan_after_the_first_chunk_and_only_that_plan()
    {
        var (client, broker) = Client();
        var guard = new FrameGuard(_time);
        guard.Start(framed: true);
        var plan = Guid.NewGuid();
        var session = new SessionRequest("ticket", "portal");

        Task<BrokerResult<AuthenticatorStepUpResult>> Chunk(Guid id) =>
            client.CallAsync<AuthenticatorStepUpResult>(AdminQueryOperations.BulkApply, new AdminBulkApplyRequest(session, id, [Guid.NewGuid()]), CancellationToken.None);

        // Without a pass not even the first chunk goes.
        Assert.Equal(FrameGuard.Refused, (await ActivityAsync(guard, () => Chunk(plan))).ErrorCode);

        guard.Passed(visible: true, spared: false);
        var (first, later, other) = await ActivityAsync(guard, async () =>
        {
            var first = await Chunk(plan);
            _time.Advance(FrameGuard.Lifetime + TimeSpan.FromMinutes(3));
            return (first, await Chunk(plan), await Chunk(Guid.NewGuid()));
        });

        Assert.Null(first.ErrorCode);
        Assert.Null(later.ErrorCode);
        Assert.Equal(FrameGuard.Refused, other.ErrorCode);
        Assert.Equal(2, broker.Sent.Count);
    }

    [Theory]
    [InlineData(OidcOperations.PrepareNextKey)]
    [InlineData(OidcOperations.SwitchKey)]
    public async Task Rotating_the_sign_in_keys_in_a_frame_needs_the_click_guards_pass(string operation)
    {
        var (client, broker) = Client();
        var guard = new FrameGuard(_time);
        guard.Start(framed: true);

        var refused = await ActivityAsync(guard, () => SendAsync(client, operation));

        Assert.Equal(FrameGuard.Refused, refused.ErrorCode);
        Assert.Empty(broker.Sent);
    }

    [Fact]
    public async Task One_click_may_send_several_requests_but_the_next_click_needs_its_own_pass()
    {
        var (client, broker) = Client();
        var guard = new FrameGuard(_time);
        guard.Start(framed: true);
        guard.Passed(visible: true, spared: false);

        var both = await ActivityAsync(guard, async () =>
            (await SendAsync(client, AdminOperations.SetEnabled)).Value is not null && (await SendAsync(client, AdminOperations.Unlock)).Value is not null);
        var next = await ActivityAsync(guard, () => SendAsync(client, AdminOperations.SetEnabled));
        var outside = await SendAsync(client, PasskeyOperations.Remove);

        Assert.True(both);
        Assert.Equal(FrameGuard.Refused, next.ErrorCode);
        // Not from a circuit at all (an endpoint, a background job): the gate isn't the guard's to keep.
        Assert.NotNull(outside.Value);
        Assert.Equal(3, broker.Sent.Count);
    }

    [Fact]
    public async Task Reads_and_the_top_level_need_no_pass_and_an_unknown_page_is_held_to_the_frames_rules()
    {
        var (client, _) = Client();
        var framed = new FrameGuard(_time);
        framed.Start(framed: true);
        var top = new FrameGuard(_time);
        top.Start(framed: false);
        var unknown = new FrameGuard(_time);

        Assert.NotNull((await ActivityAsync(framed, () => SendAsync(client, AdminOperations.GetUser))).Value);
        Assert.NotNull((await ActivityAsync(top, () => SendAsync(client, AdminOperations.ResetPassword))).Value);
        Assert.Equal(FrameGuard.Refused, (await ActivityAsync(unknown, () => SendAsync(client, AdminOperations.ResetPassword))).ErrorCode);

        // Said once: a later call can't turn it off.
        framed.Start(framed: false);
        Assert.True(framed.Framed);
    }

    [Fact]
    public async Task A_pass_is_for_the_click_just_made_only_lasts_through_that_click_and_one_on_its_way_is_waited_for()
    {
        var guard = new FrameGuard(_time);
        guard.Start(framed: true);

        // Nothing took it in time: it was for a click that changed nothing.
        guard.Passed(visible: true, spared: false);
        _time.Advance(FrameGuard.Claim + TimeSpan.FromMilliseconds(1));
        Assert.False(await ActivityAsync(guard, guard.TakeAsync));

        // A navigation drops it, and a later change can't take it.
        guard.Passed(visible: true, spared: false);
        guard.Drop();
        Assert.False(await ActivityAsync(guard, guard.TakeAsync));

        // Once taken it's that click's, through a confirmation it awaits, for its lifetime from the click.
        guard.Passed(visible: true, spared: false);
        Assert.True(await ActivityAsync(guard, async () =>
        {
            var first = await guard.TakeAsync();
            _time.Advance(FrameGuard.Lifetime - TimeSpan.FromSeconds(1));
            var later = await guard.TakeAsync();
            _time.Advance(TimeSpan.FromSeconds(2));
            return first && later && !await guard.TakeAsync();
        }));

        // The click it was reported for may await a message box first: it still takes it, seconds later, and only it.
        guard.Passed(visible: true, spared: false);
        Assert.True(await ActivityAsync(guard, async () =>
        {
            _time.Advance(TimeSpan.FromSeconds(5));
            var other = await ActivityAsync(guard, guard.TakeAsync);
            return !other && await guard.TakeAsync();
        }));

        // The report may arrive just after the click it's for.
        var waiting = EnterAsync(guard, guard.TakeAsync);
        guard.Passed(visible: true, spared: false);
        Assert.True(await waiting);
    }

    [Fact]
    public async Task Where_the_browser_cant_prove_the_frame_visible_a_pass_counts_only_right_after_a_new_step_up()
    {
        var guard = new FrameGuard(_time);
        guard.Start(framed: true);

        guard.Passed(visible: false, spared: false);
        Assert.False(await TakeNowAsync(guard));

        guard.SteppedUp();
        guard.Passed(visible: false, spared: false);
        Assert.True(await TakeNowAsync(guard));

        // The step-up counted for that one pass; an older one doesn't count at all.
        guard.Passed(visible: false, spared: false);
        Assert.False(await TakeNowAsync(guard));
        guard.SteppedUp();
        _time.Advance(FrameGuard.SteppedUpFor + TimeSpan.FromSeconds(1));
        guard.Passed(visible: false, spared: false);
        Assert.False(await TakeNowAsync(guard));

        // A form that proves who's there itself, the step-up's own button, a page nobody is signed in to.
        guard.Passed(visible: false, spared: true);
        Assert.True(await TakeNowAsync(guard));
    }

    // Takes a pass, not waiting for one to arrive.
    private Task<bool> TakeNowAsync(FrameGuard guard) => ActivityAsync(guard, guard.TakeAsync);

    [Fact]
    public void No_guarded_control_is_autofocused()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root!.FullName, "Ship.slnx")))
        {
            root = root.Parent;
        }

        var components = Path.Combine(root.FullName, "src", "Ship.Portal", "Components");
        var offenders = Directory.EnumerateFiles(components, "*.razor", SearchOption.AllDirectories)
            .SelectMany(file => Tags().Matches(File.ReadAllText(file)).Select(match => (file, tag: match.Value)))
            .Where(item => item.tag.Contains("data-guard", StringComparison.Ordinal) && AutoFocus().IsMatch(item.tag))
            .Select(item => $"{Path.GetFileName(item.file)}: {item.tag}")
            .ToList();

        Assert.Empty(offenders);
    }

    [GeneratedRegex(@"<[A-Za-z][^<>]*>", RegexOptions.Singleline)]
    private static partial Regex Tags();

    [GeneratedRegex(@"\bautofocus\b|AutoFocus\s*=\s*""(true|@true)""", RegexOptions.IgnoreCase)]
    private static partial Regex AutoFocus();
}
