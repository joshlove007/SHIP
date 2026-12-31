using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Updates;
using Ship.Channel;

namespace Ship.Tests.Updates;

/// <summary>The updater against folders in a temp directory, with a fake service and a fake clock.</summary>
public sealed class UpdateApplierTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("ship-applier-").FullName;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 31, 12, 0, 0, TimeSpan.Zero));
    private readonly ReleaseSigning _key = new();
    private readonly MemoryUpdateState _state = new();
    private readonly FakeHost _host;
    private readonly ConnectedFile _connected;
    private readonly ReleaseDownloader _downloader = new(new FakeGitHub());

    public UpdateApplierTests()
    {
        _host = new FakeHost(_root, _time);
        _connected = new ConnectedFile(Path.Combine(_root, "connected.json"));
        Directory.CreateDirectory(_host.Current);
        File.WriteAllText(Path.Combine(_host.Current, "ship-broker.exe"), "old broker");
    }

    public void Dispose()
    {
        _downloader.Dispose();
        _key.Dispose();
        Directory.Delete(_root, recursive: true);
    }

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private UpdateApplier Applier => new(_host, new ReleaseFetcher(_downloader, new ReleaseVerifier([_key.PublicPem])), _state, _connected, _time,
        NullLogger<UpdateApplier>.Instance);

    private void Stage(byte[]? exe = null)
    {
        Directory.CreateDirectory(_host.Staged);
        var manifest = ReleaseSigning.Manifest("1.6.0");
        File.WriteAllBytes(Path.Combine(_host.Staged, "ship-broker.exe"), exe ?? ReleaseSigning.Exe);
        File.WriteAllBytes(Path.Combine(_host.Staged, "broker-manifest.json"), manifest);
        File.WriteAllBytes(Path.Combine(_host.Staged, "broker-manifest.sig"), _key.Sign(manifest));
        _state.Current = new UpdateState { From = "1.5.3", To = "1.6.0", Step = UpdateStep.Staged, StartedAt = _time.GetUtcNow(), RequestedBy = "jordan.langley", WasConnected = true };
    }

    private string Running => File.ReadAllText(Path.Combine(_host.Current, "ship-broker.exe"));

    [Fact]
    public async Task A_new_broker_that_connects_is_kept()
    {
        Stage();
        // The new broker connects as soon as it's started.
        _host.Started = () => _connected.Write("1.6.0+abc", _time.GetUtcNow());

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.Updated, result!.Result);
        Assert.Equal("pretend this is ship-broker.exe", Running);
        Assert.Equal("old broker", File.ReadAllText(Path.Combine(_host.Previous, "ship-broker.exe")));
        Assert.False(Directory.Exists(_host.Staged));
        Assert.True(_host.Unregistered);
        Assert.Equal([UpdateStep.Swapping, UpdateStep.Swapped, UpdateStep.Finished], _state.Written.Select(state => state.Step));
    }

    [Fact]
    public async Task A_new_broker_that_never_connects_is_rolled_back()
    {
        Stage();

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.RolledBack, result!.Result);
        Assert.Contains("didn't connect", result.Reason, StringComparison.Ordinal);
        Assert.Equal("old broker", Running);
        Assert.Equal("pretend this is ship-broker.exe", File.ReadAllText(Path.Combine(_host.Failed, "ship-broker.exe")));
        Assert.True(_time.GetUtcNow() - _state.Current!.SwappedAt >= UpdateApplier.ConnectTimeout);
        Assert.True(_host.IsRunning);
    }

    [Fact]
    public async Task A_crash_looping_broker_that_only_the_old_version_reports_is_rolled_back()
    {
        Stage();
        // An old connected.json, or one from the version being replaced, doesn't count.
        _connected.Write("1.6.0", _time.GetUtcNow() - TimeSpan.FromMinutes(1));
        _host.Started = () => _connected.Write("1.5.3", _time.GetUtcNow());

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.RolledBack, result!.Result);
        Assert.Equal("old broker", Running);
    }

    [Fact]
    public async Task While_the_portal_is_down_it_waits_before_blaming_the_new_broker()
    {
        Stage();
        _host.PortalUp = false;
        var started = _time.GetUtcNow();
        _host.Delayed = () =>
        {
            // The portal comes back after 20 minutes and the new broker connects to it.
            if (_time.GetUtcNow() - started >= TimeSpan.FromMinutes(20))
            {
                _connected.Write("1.6.0", _time.GetUtcNow());
            }
        };

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.Updated, result!.Result);
    }

    [Fact]
    public async Task A_portal_down_for_good_still_ends_in_a_rollback()
    {
        Stage();
        _host.PortalUp = false;

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.RolledBack, result!.Result);
        Assert.True(_time.GetUtcNow() - _state.Current!.SwappedAt >= UpdateApplier.ConnectTimeout + UpdateApplier.PortalDownGrace);
    }

    [Fact]
    public async Task Staged_files_changed_after_the_service_checked_them_are_refused()
    {
        Stage(exe: "planted"u8.ToArray());

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.NotChanged, result!.Result);
        Assert.Equal("old broker", Running);
        Assert.False(_host.Stopped);
        Assert.False(Directory.Exists(_host.Staged));
    }

    [Fact]
    public async Task An_untrusted_folder_is_refused_before_anything_stops()
    {
        Stage();
        _host.Untrusted.Add(_host.Previous);

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.NotChanged, result!.Result);
        Assert.Contains("can be changed by others", result.Reason, StringComparison.Ordinal);
        Assert.False(_host.Stopped);
    }

    [Fact]
    public async Task Interrupted_after_the_first_rename_it_finishes_the_swap()
    {
        Stage();
        Directory.Move(_host.Current, _host.Previous);
        _state.Current = _state.Current! with { Step = UpdateStep.Swapping };
        _host.Started = () => _connected.Write("1.6.0", _time.GetUtcNow());

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.Updated, result!.Result);
        Assert.Equal("pretend this is ship-broker.exe", Running);
        Assert.Equal("old broker", File.ReadAllText(Path.Combine(_host.Previous, "ship-broker.exe")));
    }

    [Fact]
    public async Task A_reboot_past_the_deadline_still_waits_five_minutes_after_it_starts_again()
    {
        Stage();
        Directory.Move(_host.Current, _host.Previous);
        Directory.Move(_host.Staged, _host.Current);
        _state.Current = _state.Current! with { Step = UpdateStep.Swapped, SwappedAt = _time.GetUtcNow() };
        // The DC took ten minutes to come back.
        _time.Advance(TimeSpan.FromMinutes(10));
        var resumed = _time.GetUtcNow();

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.RolledBack, result!.Result);
        Assert.True(_time.GetUtcNow() - resumed >= UpdateApplier.ConnectTimeout);
        Assert.True(_host.IsRunning);
    }

    [Fact]
    public async Task After_a_reboot_a_new_broker_that_connects_is_kept()
    {
        Stage();
        Directory.Move(_host.Current, _host.Previous);
        Directory.Move(_host.Staged, _host.Current);
        _state.Current = _state.Current! with { Step = UpdateStep.Swapped, SwappedAt = _time.GetUtcNow() };
        _time.Advance(TimeSpan.FromMinutes(10));
        var resumed = _time.GetUtcNow();
        _host.Delayed = () =>
        {
            if (_time.GetUtcNow() - resumed >= TimeSpan.FromMinutes(2))
            {
                _connected.Write("1.6.0", _time.GetUtcNow());
            }
        };

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.Updated, result!.Result);
        Assert.Equal("pretend this is ship-broker.exe", Running);
    }

    [Fact]
    public async Task Interrupted_halfway_through_a_rollback_it_finishes_it()
    {
        Stage();
        Directory.Move(_host.Current, _host.Previous);
        Directory.Move(_host.Staged, _host.Failed);
        _state.Current = _state.Current! with { Step = UpdateStep.RollingBack, Reason = "the new broker didn't connect" };

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.RolledBack, result!.Result);
        Assert.Equal("old broker", Running);
    }

    [Fact]
    public async Task With_neither_broker_in_place_it_says_so()
    {
        Stage();
        Directory.Delete(_host.Current, recursive: true);
        _state.Current = _state.Current! with { Step = UpdateStep.RollingBack, Reason = "the new broker didn't connect" };

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.Failed, result!.Result);
        Assert.Contains("neither the new nor the previous broker", result.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_service_that_wont_stop_leaves_the_old_broker_in_place()
    {
        Stage();
        _host.StopFails = true;

        var result = await Applier.RunAsync(Token);

        Assert.Equal(BrokerUpdateResult.RolledBack, result!.Result);
        Assert.Equal("old broker", Running);
    }

    [Fact]
    public async Task Nothing_to_do_without_an_update()
    {
        Assert.Null(await Applier.RunAsync(Token));
        Assert.True(_host.Unregistered);
    }

    private sealed class FakeHost(string root, FakeTimeProvider time) : IUpdateSwapHost
    {
        public string Current { get; } = Path.Combine(root, "SHIP Broker");
        public string Staged => Current + ".update";
        public string Previous => Current + ".previous";
        public string Failed => Current + ".failed";
        public string StagedFolder => Staged;
        public string FileName => "ship-broker.exe";

        public HashSet<string> Untrusted { get; } = [];
        public bool PortalUp { get; set; } = true;
        public bool StopFails { get; set; }
        public bool IsRunning { get; private set; } = true;
        public bool Stopped { get; private set; }
        public bool Unregistered { get; private set; }
        public Action? Started { get; set; }
        public Action? Delayed { get; set; }

        public bool Exists(string path) => Directory.Exists(path);

        public string? UntrustedReason(string path) => Untrusted.Contains(path) ? $"{path} can be changed by others" : null;

        public void Rename(string source, string destination) => Directory.Move(source, destination);

        public void Delete(string path) => Directory.Delete(path, recursive: true);

        public Task StopServiceAsync(TimeSpan timeout, CancellationToken cancellationToken)
        {
            if (StopFails)
            {
                throw new TimeoutException("didn't stop");
            }

            Stopped = true;
            IsRunning = false;
            return Task.CompletedTask;
        }

        public Task StartServiceAsync(CancellationToken cancellationToken)
        {
            if (!IsRunning)
            {
                IsRunning = true;
                Started?.Invoke();
            }

            return Task.CompletedTask;
        }

        public Task<bool> PortalAnswersAsync(CancellationToken cancellationToken) => Task.FromResult(PortalUp);

        public Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken)
        {
            time.Advance(delay);
            Delayed?.Invoke();
            return Task.CompletedTask;
        }

        public void Unregister() => Unregistered = true;
    }
}
