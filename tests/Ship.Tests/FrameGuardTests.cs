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
    public async Task A_pass_waits_two_minutes_at_most_and_one_on_its_way_is_waited_for()
    {
        var guard = new FrameGuard(_time);
        guard.Start(framed: true);

        guard.Passed(visible: true, spared: false);
        _time.Advance(FrameGuard.Lifetime + TimeSpan.FromSeconds(1));
        Assert.False(await ActivityAsync(guard, guard.TakeAsync));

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
