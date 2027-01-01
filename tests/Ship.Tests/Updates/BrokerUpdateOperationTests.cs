using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;
using Ship.Broker.Core.Updates;
using Ship.Channel;
using Ship.Tests.Broker;

namespace Ship.Tests.Updates;

/// <summary>Who may ask the broker to update itself, and what it does with the request.</summary>
public sealed class BrokerUpdateOperationTests : IDisposable
{
    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = TestBroker.Clock();
    private readonly InMemoryPolicyFile _file = new("""{ "Admin": { "Group": "SHIP Admins" } }""");
    private readonly FakeDirectory _directory = new();
    private readonly ReleaseSigning _key = new();
    private readonly FakeGitHub _github = new();
    private readonly string _root = Directory.CreateTempSubdirectory("ship-update-op-").FullName;
    private readonly FakeInstaller _installer;
    private readonly MemoryUpdateState _state = new();
    private bool _noKeys;
    private IBrokerRequestHandler? _broker;
    private BrokerUpdates? _updates;

    public BrokerUpdateOperationTests() => _installer = new FakeInstaller(_root);

    public void Dispose()
    {
        _key.Dispose();
        // A held download (a test that failed before letting it go) mustn't keep the run waiting.
        _github.Release();
        // A test may end with an update still running (it only checks the answer), and that run works in and tidies the
        // staging folder under the root. Let it finish before the root goes, so the two never race.
        try
        {
            _updates?.Running?.Wait(TimeSpan.FromSeconds(30));
        }
        catch (AggregateException)
        {
            // How the run ended is each test's business; here it only has to be over.
        }

        _updates?.Dispose();
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (DirectoryNotFoundException)
        {
            // Already gone (or a folder under it was, while it was being deleted): nothing left to tidy.
        }
    }

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policyFile: _file,
        services: services =>
        {
            services.AddSingleton<IUpdateInstaller>(_installer);
            services.AddSingleton<IUpdateStateStore>(_state);
            services.AddSingleton(new ReleaseDownloader(_github));
            services.AddSingleton(provider => new ReleaseFetcher(provider.GetRequiredService<ReleaseDownloader>(), new ReleaseVerifier(_noKeys ? [] : [_key.PublicPem])));
        },
        policies: (services, policy) => services.AddBrokerUpdates(policy),
        built: provider => _updates = provider.GetRequiredService<BrokerUpdates>());

    private void Publish(string version)
    {
        var manifest = ReleaseSigning.Manifest(version);
        _github.ReleaseFile(version, "broker-manifest.json", manifest);
        _github.ReleaseFile(version, "broker-manifest.sig", _key.Sign(manifest));
        _github.ReleaseFile(version, "ship-broker.exe", ReleaseSigning.Exe);
    }

    private Task<BrokerResponse> UpdateAsync(SessionRequest session, string version) =>
        Broker.SendAsync(_time, BrokerUpdateOperations.Update, new BrokerUpdateRequest(session, version));

    private async Task<BrokerUpdateStatus> StatusAsync(SessionRequest session) =>
        (await Broker.SendAsync(_time, BrokerUpdateOperations.Status, session)).PayloadAs<BrokerUpdateStatus>()!;

    [Fact]
    public async Task An_admin_who_just_confirmed_gets_the_release_downloaded_checked_and_handed_to_the_updater()
    {
        Publish("1.6.0");
        var session = await Broker.SignInAsync(_time);
        // The download waits until it's let go, so the answer and the status are seen while it's still downloading.
        _github.Hold();

        var response = await UpdateAsync(session, "1.6.0");
        var during = await StatusAsync(session);
        _github.Release();
        await _updates!.Running!;

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(BrokerUpdateStep.Downloading, response.PayloadAs<BrokerUpdateStatus>()!.Step);
        Assert.Equal(BrokerUpdateStep.Downloading, during.Step);
        Assert.Equal("1.6.0", _installer.HandedOff!.Version);
        Assert.Equal(UpdateStep.Staged, _state.Current!.Step);
        Assert.Equal("1.5.3", _state.Current.From);
        Assert.Equal("jordan.langley", _state.Current.RequestedBy);
        var status = await StatusAsync(session);
        Assert.Equal(BrokerUpdateStep.Installing, status.Step);
        Assert.True(status.CanSelfUpdate);
    }

    [Fact]
    public async Task Someone_outside_the_admin_group_is_refused()
    {
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(Ship.Channel.AdminErrorCodes.NotAdmin, (await UpdateAsync(session, "1.6.0")).ErrorCode);
        Assert.Empty(_github.Requested);
    }

    [Theory]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins" } }""")]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins", "ConfirmItsYou": false } }""")]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins", "ConfirmItsYou": false, "ConfirmAccountChanges": "DontAsk", "ConfirmPasswordResets": "DontAsk", "ConfirmProtectedAccounts": "DontAsk", "ConfirmTrustSettings": "DontAsk", "ConfirmTakeoverSettings": "DontAsk" } }""")]
    public async Task A_stale_confirm_is_refused_whatever_Confirm_its_you_says(string policy)
    {
        _file.Write(policy);
        Publish("1.6.0");
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(16));

        var response = await UpdateAsync(session, "1.6.0");

        Assert.Equal(BrokerUpdateErrorCodes.ConfirmNeeded, response.ErrorCode);
        Assert.Empty(_github.Requested);
        Assert.Null(_state.Current);
    }

    [Theory]
    [InlineData("../1.6.0")]
    [InlineData("v1.6.0")]
    [InlineData("")]
    [InlineData("1.6.0\n")]
    [InlineData("1.6.0/../../x")]
    public async Task A_version_that_isnt_one_is_refused(string version)
    {
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(BrokerUpdateErrorCodes.InvalidVersion, (await UpdateAsync(session, version)).ErrorCode);
        Assert.Empty(_github.Requested);
    }

    [Theory]
    [InlineData("1.5.3")]
    [InlineData("1.5.0")]
    [InlineData("1.6.0-rc.1")]
    public async Task The_same_an_older_or_a_prerelease_version_is_refused_before_downloading(string version)
    {
        var session = await Broker.SignInAsync(_time);

        var response = await UpdateAsync(session, version);

        Assert.False(response.Success);
        Assert.Equal(BrokerUpdateErrorCodes.NotNewer, response.ErrorCode);
        Assert.Empty(_github.Requested);
    }

    [Fact]
    public async Task Turned_off_in_the_settings_it_refuses()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "BrokerUpdates": { "AllowFromPortal": false } }""");
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(BrokerUpdateErrorCodes.Off, (await UpdateAsync(session, "1.6.0")).ErrorCode);
        Assert.False((await StatusAsync(session)).CanSelfUpdate);
    }

    [Fact]
    public async Task Without_a_pinned_key_it_says_it_isnt_set_up()
    {
        _noKeys = true;
        var session = await Broker.SignInAsync(_time);

        var response = await UpdateAsync(session, "1.6.0");
        var status = await StatusAsync(session);

        Assert.Equal(BrokerUpdateErrorCodes.Unavailable, response.ErrorCode);
        Assert.False(status.CanSelfUpdate);
        Assert.Contains("no release signing key", status.Unavailable, StringComparison.Ordinal);
        Assert.Empty(_github.Requested);
    }

    [Fact]
    public async Task An_untrusted_folder_is_refused()
    {
        _installer.StagingProblem = "C:\\Program Files\\SHIP Broker.previous is a link";
        var session = await Broker.SignInAsync(_time);

        var response = await UpdateAsync(session, "1.6.0");

        Assert.Equal(BrokerUpdateErrorCodes.Unavailable, response.ErrorCode);
        Assert.Contains("is a link", response.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_one_update_runs_at_a_time()
    {
        Publish("1.6.0");
        var session = await Broker.SignInAsync(_time);

        Assert.True((await UpdateAsync(session, "1.6.0")).Success);
        await _updates!.Running!;
        // Handed to the updater but not finished: still running.
        Assert.Equal(BrokerUpdateErrorCodes.InProgress, (await UpdateAsync(await Broker.SignInAsync(_time), "1.6.0")).ErrorCode);
    }

    [Fact]
    public async Task At_most_three_an_hour()
    {
        var session = await Broker.SignInAsync(_time);
        for (var i = 0; i < 3; i++)
        {
            // Nothing published: each fails at the download and finishes, freeing the slot.
            Assert.True((await UpdateAsync(session, "1.6.0")).Success);
            await _updates!.Running!;
            Assert.Equal(BrokerUpdateResult.NotChanged, _state.Current!.Result);
        }

        Assert.Equal(BrokerUpdateErrorCodes.RateLimited, (await UpdateAsync(session, "1.6.0")).ErrorCode);
        _time.Advance(TimeSpan.FromMinutes(61));
        Assert.True((await UpdateAsync(await Broker.SignInAsync(_time), "1.6.0")).Success);
    }

    [Fact]
    public async Task A_bad_download_changes_nothing_and_says_why()
    {
        var manifest = ReleaseSigning.Manifest("1.6.0");
        _github.ReleaseFile("1.6.0", "broker-manifest.json", manifest);
        _github.ReleaseFile("1.6.0", "broker-manifest.sig", _key.Sign(manifest));
        _github.ReleaseFile("1.6.0", "ship-broker.exe", "tampered"u8.ToArray());
        var session = await Broker.SignInAsync(_time);

        await UpdateAsync(session, "1.6.0");
        await _updates!.Running!;
        var status = await StatusAsync(session);

        Assert.Equal(BrokerUpdateResult.NotChanged, status.Result);
        Assert.Contains("isn't the file the signed manifest lists", status.Reason, StringComparison.Ordinal);
        Assert.Null(_installer.HandedOff);
        Assert.False(Directory.Exists(_installer.Staging));
    }

    [Fact]
    public async Task A_download_the_service_restarted_during_is_dropped_at_start()
    {
        _state.Current = new UpdateState { From = "1.5.3", To = "1.6.0", Step = UpdateStep.Downloading, StartedAt = _time.GetUtcNow() };
        _ = Broker;

        _updates!.AtStart();

        Assert.Equal(BrokerUpdateResult.NotChanged, _state.Current.Result);
        Assert.True(_state.Current.IsFinished);
        Assert.Equal(1, _installer.CleanUps);
    }

    [Fact]
    public async Task The_status_needs_an_admin_too()
    {
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var session = await Broker.SignInAsync(_time);

        var response = await Broker.SendAsync(_time, BrokerUpdateOperations.Status, session);

        Assert.Equal(Ship.Channel.AdminErrorCodes.NotAdmin, response.ErrorCode);
    }

    [Fact]
    public void Broker_updates_count_as_a_trust_setting() =>
        Assert.Equal(ConfirmGroup.TrustSettings, ConfirmGroups.ForSection(BrokerUpdatePolicy.SectionName));

    [Fact]
    public void An_old_brokers_hello_still_reads_and_says_it_cant_update_itself()
    {
        var hello = JsonSerializer.Deserialize<BrokerHello>("""{"protocolVersion":1,"brokerVersion":"1.5.3","machineName":"DC1","domainName":null}""", ChannelProtocol.JsonOptions)!;

        Assert.False(hello.CanSelfUpdate);
    }
}
