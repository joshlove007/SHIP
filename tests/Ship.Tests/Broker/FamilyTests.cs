using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Family;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Tests.Broker;

public class FamilyTests
{
    private const string Pam = "pam.parent";
    private const string NewPassword = "Otter-Lamp-Brick-47";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly TestStore _store = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Family:Enabled"] = "true",
        ["Family:KidOus:0"] = FakeDirectory.KidsOu,
        ["Family:ParentsCanManage"] = "true",
        ["Family:TimeZone"] = "UTC",
        ["Family:Bedtime"] = "true",
    };

    private readonly DirectoryAccount _pam;
    private readonly Guid _emma;
    private IServiceProvider? _services;
    private IBrokerRequestHandler? _broker;

    public FamilyTests()
    {
        // Thursday 17 December 2026, 12:00 UTC: inside School nights (Sun-Thu 07:00 to 21:00).
        _directory.AddOu(FakeDirectory.KidsOu);
        _pam = _directory.Add("1600", Pam, "pam@personal.example");
        _emma = _directory.AddKid(1, "Emma Parent", "emma", _pam.DistinguishedName).Id;
    }

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
        services: services => services.AddSingleton<IFamilyStore>(_store),
        built: provider => _services = provider);

    private FamilyScheduler Scheduler
    {
        get
        {
            _ = Broker;
            return _services!.GetRequiredService<FamilyScheduler>();
        }
    }

    private Task<SessionRequest> SignInAsync(string username = Pam) => Broker.SignInAsync(_time, username);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private string? LogonHours(Guid id) => _directory.Object(id).Text("logonHours");

    private bool Disabled(Guid id) => (int.Parse(_directory.Object(id).Text("userAccountControl")!, System.Globalization.CultureInfo.InvariantCulture) & 0x2) != 0;

    private static string Week(DateTimeOffset now, params string[] days) =>
        AccountRestrictions.LogonHours(ScheduleHours.Week(
            [.. days.Select(name => name == "School nights" ? new ScheduleWindow(ScheduleHours.ParseDays("Sun-Thu")!, 7, 21) : new ScheduleWindow(ScheduleHours.ParseDays("Fri,Sat")!, 8, 22))],
            TimeZoneInfo.Utc, now))!;

    private async Task<FamilyKid> ApplyScheduleAsync(Guid kid, bool bedtime = false)
    {
        var admin = await SignInAsync("jordan.langley");
        var response = await SendAsync(FamilyOperations.SetSchedule, new FamilyScheduleRequest(admin, kid.ToString("D"), FamilyHoursMode.Schedule, ["School nights", "Weekends"], Bedtime: bedtime));
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<FamilyKid>()!;
    }

    [Fact]
    public async Task A_parent_sees_and_changes_only_their_own_kids_inside_the_kids_OUs()
    {
        var other = _directory.Add("1601", "olly.other", null);
        var cousin = _directory.AddKid(2, "Cousin Other", "cousin", other.DistinguishedName).Id;
        var outside = _directory.AddKid(3, "Outside Kid", "outside", _pam.DistinguishedName, container: "OU=Staff," + FakeDirectory.DomainDn).Id;
        var guarded = _directory.AddKid(4, "Guarded Kid", "guarded", _pam.DistinguishedName, adminCount: 1).Id;
        var admin = _directory.AddKid(5, "Admin Kid", "adminkid", _pam.DistinguishedName, groups: [FakeDirectory.DomainUsers, FakeDirectory.AdminGroupSid]).Id;
        var session = await SignInAsync();

        var mine = await SendAsync(FamilyOperations.Mine, session);
        Assert.True(mine.Success, mine.ErrorMessage);
        Assert.Equal(["emma"], mine.PayloadAs<FamilyView>()!.Kids.Select(kid => kid.SamAccountName));

        // Someone else's kid and their own kid outside the kids' OUs get the same answer as a kid that doesn't exist.
        foreach (var id in new[] { cousin, outside, Guid.NewGuid() })
        {
            var refused = await SendAsync(FamilyOperations.ResetPassword, new FamilyPasswordRequest(session, id.ToString("D"), NewPassword));
            Assert.Equal(FamilyErrorCodes.NotFound, refused.ErrorCode);
        }

        // A protected account, or an admin, is never reachable through family accounts even when it names them.
        foreach (var id in new[] { guarded, admin })
        {
            var refused = await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, id.ToString("D"), true));
            Assert.Equal(FamilyErrorCodes.Protected, refused.ErrorCode);
        }

        Assert.Empty(_directory.ResetPasswords);
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("modify", StringComparison.Ordinal));

        var reset = await SendAsync(FamilyOperations.ResetPassword, new FamilyPasswordRequest(session, _emma.ToString("D"), NewPassword));
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(NewPassword, _directory.ResetPasswords[_emma]);
        Assert.Contains($"reset {_emma} by {Pam}", _directory.AdminCalls);
    }

    [Fact]
    public async Task Family_accounts_never_change_an_app_account()
    {
        var sid = _directory.Named("emma").Sid;
        _directory.Replace((await _directory.FindBySidAsync(sid, TestContext.Current.CancellationToken))! with { IsAppAccount = true });
        var session = await SignInAsync();

        var refused = await SendAsync(FamilyOperations.ResetPassword, new FamilyPasswordRequest(session, _emma.ToString("D"), NewPassword));

        Assert.Equal(FamilyErrorCodes.Protected, refused.ErrorCode);
        Assert.Empty(_directory.ResetPasswords);
    }

    [Fact]
    public async Task Parents_are_refused_when_they_may_not_manage_or_are_kids_themselves()
    {
        var kid = await SignInAsync("emma");
        var refused = await SendAsync(FamilyOperations.Mine, kid);
        Assert.Equal(FamilyErrorCodes.Disabled, refused.ErrorCode);

        _policy["Family:ParentsCanManage"] = "false";
        _broker = null;
        var session = await SignInAsync();
        Assert.Equal(FamilyErrorCodes.Disabled, (await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).ErrorCode);
        Assert.False((await SendAsync(FamilyOperations.Capabilities, session)).PayloadAs<FamilyCapabilities>()!.IsParent);
        Assert.False(Disabled(_emma));
    }

    [Fact]
    public async Task Pausing_disables_now_and_only_what_was_paused_here_can_be_unpaused()
    {
        var session = await SignInAsync();
        var paused = await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true));
        Assert.True(paused.Success, paused.ErrorMessage);
        Assert.True(Disabled(_emma));
        Assert.True(paused.PayloadAs<FamilyKid>()!.Paused);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7660 && record.Message.Contains("pause", StringComparison.Ordinal));

        var unpaused = await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false));
        Assert.True(unpaused.Success, unpaused.ErrorMessage);
        Assert.False(Disabled(_emma));

        // Disabled by someone else: a parent can't undo that.
        _directory.Object(_emma).Values["userAccountControl"] = ["514"];
        var refused = await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false));
        Assert.Equal(FamilyErrorCodes.NotPaused, refused.ErrorCode);
        Assert.True(Disabled(_emma));

        // Nor by pausing it first and then unpausing it.
        Assert.Equal(FamilyErrorCodes.NotPaused, (await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).ErrorCode);
        Assert.Equal(FamilyErrorCodes.NotPaused, (await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false))).ErrorCode);
        Assert.True(Disabled(_emma));
    }

    [Fact]
    public async Task A_pause_ends_when_someone_else_enables_the_account()
    {
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).Success);

        // An admin enables it; pausing again really disables it again.
        _directory.Object(_emma).Values["userAccountControl"] = ["512"];
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).Success);
        Assert.True(Disabled(_emma));

        // An admin enables it and the parent presses Unpause (nothing to do), then the admin disables it: that stays.
        _directory.Object(_emma).Values["userAccountControl"] = ["512"];
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false))).Success);
        _directory.Object(_emma).Values["userAccountControl"] = ["514"];
        Assert.Equal(FamilyErrorCodes.NotPaused, (await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false))).ErrorCode);
        Assert.True(Disabled(_emma));
        _directory.Object(_emma).Values["userAccountControl"] = ["512"];
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).Success);

        // An admin enables it, the scheduler sees that, then the admin disables it: the parent can't unpause that.
        _directory.Object(_emma).Values["userAccountControl"] = ["512"];
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        _directory.Object(_emma).Values["userAccountControl"] = ["514"];
        Assert.Equal(FamilyErrorCodes.NotPaused, (await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false))).ErrorCode);
        Assert.True(Disabled(_emma));
    }

    [Fact]
    public async Task Members_of_helpdesk_groups_are_never_kids_even_with_the_helpdesk_off()
    {
        _policy["Helpdesk:Groups:0"] = FakeDirectory.HelpdeskGroup;
        var helper = _directory.AddKid(2, "Helper Kid", "helper", _pam.DistinguishedName, groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk]).Id;
        var session = await SignInAsync();

        var refused = await SendAsync(FamilyOperations.ResetPassword, new FamilyPasswordRequest(session, helper.ToString("D"), NewPassword));
        Assert.Equal(FamilyErrorCodes.Protected, refused.ErrorCode);
        Assert.DoesNotContain(helper, _directory.ResetPasswords.Keys);
    }

    [Fact]
    public async Task An_extension_adds_time_and_is_taken_back_when_it_ends()
    {
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 20, 40, 0, TimeSpan.Zero));
        await ApplyScheduleAsync(_emma);
        var scheduled = Week(_time.GetUtcNow(), "School nights", "Weekends");
        Assert.Equal(scheduled, LogonHours(_emma));

        var session = await SignInAsync();
        var extended = await SendAsync(FamilyOperations.Extend, new FamilyExtendRequest(session, _emma.ToString("D"), Minutes: 30));
        Assert.True(extended.Success, extended.ErrorMessage);
        Assert.Equal(new DateTimeOffset(2026, 12, 17, 21, 10, 0, TimeSpan.Zero), extended.PayloadAs<FamilyKid>()!.ExtensionUntil);
        Assert.True(AccountRestrictions.Hours(LogonHours(_emma))[(4 * 24) + 21]);
        Assert.Contains($"modify {_emma} logonHours by {Pam}", _directory.AdminCalls);

        // Longer than the most allowed at once is refused.
        var tooLong = await SendAsync(FamilyOperations.Extend, new FamilyExtendRequest(session, _emma.ToString("D"), Minutes: 4 * 60));
        Assert.Equal(FamilyErrorCodes.ExtensionRefused, tooLong.ErrorCode);

        // Before it ends nothing changes; once it has, the scheduler writes the schedule back, as the parent who granted it.
        _time.Advance(TimeSpan.FromMinutes(20));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.True(AccountRestrictions.Hours(LogonHours(_emma))[(4 * 24) + 21]);
        _time.Advance(TimeSpan.FromMinutes(11));
        _directory.AdminCalls.Clear();
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal(scheduled, LogonHours(_emma));
        Assert.Equal([$"modify {_emma} logonHours by {Pam}"], _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal)));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7665);
        Assert.Null(FamilyState.Parse(_store.Read()).Kids[_emma].ExtensionUntil);
    }

    [Fact]
    public async Task An_extension_is_not_taken_back_by_a_parent_who_lost_the_kid_and_says_so()
    {
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 20, 40, 0, TimeSpan.Zero));
        await ApplyScheduleAsync(_emma);
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Extend, new FamilyExtendRequest(session, _emma.ToString("D"), Until: "21:30"))).Success);
        var extended = LogonHours(_emma);

        _directory.Object(_emma).Values.Remove("manager");
        _time.Advance(TimeSpan.FromMinutes(51));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal(extended, LogonHours(_emma));
        Assert.Contains("may no longer", FamilyState.Parse(_store.Read()).Kids[_emma].Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hours_are_written_again_when_the_week_changes_them_and_left_alone_when_changed_outside_SHIP()
    {
        _policy["Family:TimeZone"] = "America/Chicago";
        // The week before daylight saving time starts in Chicago (Sunday 14 March 2027).
        _time.SetUtcNow(new DateTimeOffset(2027, 3, 10, 18, 0, 0, TimeSpan.Zero));
        await ApplyScheduleAsync(_emma);
        var before = LogonHours(_emma);

        _time.SetUtcNow(new DateTimeOffset(2027, 3, 14, 12, 0, 0, TimeSpan.Zero));
        _directory.AdminCalls.Clear();
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.NotEqual(before, LogonHours(_emma));
        Assert.Equal([$"modify {_emma} logonHours by jordan.langley"], _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal)));

        // Someone changes the hours in ADUC: the next week's rewrite leaves them alone and the admin sees why.
        _directory.Object(_emma).Values["logonHours"] = [new string('F', 42)[..40] + "00"];
        _time.SetUtcNow(new DateTimeOffset(2027, 3, 21, 12, 0, 0, TimeSpan.Zero));
        _directory.AdminCalls.Clear();
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("modify", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7667);
        Assert.True(FamilyState.Parse(_store.Read()).Kids[_emma].HoursStopped);
    }

    [Fact]
    public async Task Bedtime_disables_and_enables_only_kids_inside_the_kids_OUs_that_it_disabled()
    {
        var moved = _directory.AddKid(2, "Moved Kid", "moved", _pam.DistinguishedName).Id;
        var guarded = _directory.AddKid(3, "Guarded Kid", "guarded", _pam.DistinguishedName).Id;
        await ApplyScheduleAsync(_emma, bedtime: true);
        await ApplyScheduleAsync(moved, bedtime: true);
        await ApplyScheduleAsync(guarded, bedtime: true);

        // After the schedule was applied, one kid moves out of the kids' OUs and another becomes protected.
        _directory.Object(moved).DistinguishedName = "CN=Moved Kid,OU=Staff," + FakeDirectory.DomainDn;
        _directory.Recovery[_directory.Named("guarded").Sid] = (null, 1, [FakeDirectory.DomainUsers]);

        // Thursday 21:00 UTC: School nights end.
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal([$"disable {_emma:D}"], _directory.BedtimeCalls);
        Assert.True(Disabled(_emma));
        Assert.False(Disabled(moved));
        Assert.False(Disabled(guarded));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7668);
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 7670));

        // Friday 08:00: Weekends start, and only what bedtime disabled is enabled again.
        _directory.BedtimeCalls.Clear();
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 18, 8, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal([$"enable {_emma:D}"], _directory.BedtimeCalls);
        Assert.False(Disabled(_emma));
    }

    [Fact]
    public async Task Bedtime_leaves_a_kid_alone_that_moved_out_of_the_kids_OUs_while_it_looked()
    {
        await ApplyScheduleAsync(_emma, bedtime: true);
        // The kid's object still reads as inside, but the later membership lookup finds it in Staff already.
        var account = _directory.Named("emma");
        _directory.Replace(account with { DistinguishedName = "CN=Emma Parent,OU=Staff," + FakeDirectory.DomainDn });

        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Empty(_directory.BedtimeCalls);
        Assert.False(Disabled(_emma));
    }

    [Fact]
    public async Task Bedtime_forgets_a_kid_someone_enabled_so_their_later_disable_stays()
    {
        await ApplyScheduleAsync(_emma, bedtime: true);
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.True(Disabled(_emma));

        // An admin enables the account at night, then disables it again before morning.
        _directory.Object(_emma).Values["userAccountControl"] = ["512"];
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 23, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        _directory.Object(_emma).Values["userAccountControl"] = ["514"];

        _directory.BedtimeCalls.Clear();
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 18, 8, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Empty(_directory.BedtimeCalls);
        Assert.True(Disabled(_emma));
    }

    [Fact]
    public async Task Bedtime_never_enables_a_paused_kid_or_one_disabled_by_someone_else()
    {
        var other = _directory.AddKid(2, "Other Kid", "other", _pam.DistinguishedName).Id;
        await ApplyScheduleAsync(_emma, bedtime: true);
        await ApplyScheduleAsync(other, bedtime: true);
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).Success);
        _directory.Object(other).Values["userAccountControl"] = ["514"];

        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 18, 8, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);

        Assert.Empty(_directory.BedtimeCalls);
        Assert.True(Disabled(_emma));
        Assert.True(Disabled(other));
    }

    [Fact]
    public async Task Bedtime_needs_the_setting_and_direct_LDAP_mode_offers_nothing()
    {
        _policy["Family:Bedtime"] = "false";
        var admin = await SignInAsync("jordan.langley");
        var refused = await SendAsync(FamilyOperations.SetSchedule, new FamilyScheduleRequest(admin, _emma.ToString("D"), FamilyHoursMode.Schedule, ["School nights"], Bedtime: true));
        Assert.Equal(FamilyErrorCodes.Disabled, refused.ErrorCode);
        Assert.Null(LogonHours(_emma));

        _directory.FamilyAvailable = false;
        Assert.Equal(FamilyErrorCodes.Disabled, (await SendAsync(FamilyOperations.AdminOverview, admin)).ErrorCode);
    }

    [Fact]
    public async Task A_cancelled_change_puts_back_what_SHIP_remembers()
    {
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).Success);

        // Cancelled before the directory is asked: the pause SHIP saved first must not be forgotten.
        _directory.BeforeNextModify = () => throw new OperationCanceledException();
        try
        {
            await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false));
        }
        catch (OperationCanceledException)
        {
        }

        Assert.True(Disabled(_emma));
        Assert.True(FamilyState.Parse(_store.Read()).Kids[_emma].Paused);
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false))).Success);
        Assert.False(Disabled(_emma));
    }

    [Fact]
    public async Task A_change_that_would_remember_too_many_kids_is_refused_before_anything_is_written()
    {
        var full = new FamilyState();
        for (var i = 0; i < FamilyState.MaxKids; i++)
        {
            full.Kids[Guid.NewGuid()] = new FamilyKidState { Sid = $"S-1-5-21-1-2-3-{100_000 + i}", Bedtime = true };
        }

        _store.Write(full.ToJson());
        var session = await SignInAsync();
        var refused = await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true));
        Assert.Equal(BrokerErrorCodes.BrokerError, refused.ErrorCode);
        Assert.False(Disabled(_emma));
        Assert.Equal(FamilyState.MaxKids, FamilyState.Parse(_store.Read()).Kids.Count);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7674);

        // Nothing to remember (any time), so it's saved, but Active Directory refuses: what's put back is the state as read.
        _directory.Object(_emma).DenyWrite.Add("logonHours");
        var admin = await SignInAsync("jordan.langley");
        var denied = await SendAsync(FamilyOperations.SetSchedule, new FamilyScheduleRequest(admin, _emma.ToString("D"), FamilyHoursMode.NotManaged, null));
        Assert.Equal(AdminErrorCodes.AccessDenied, denied.ErrorCode);
        Assert.Equal(FamilyState.MaxKids, FamilyState.Parse(_store.Read()).Kids.Count);
    }

    [Fact]
    public async Task Changes_with_nothing_to_write_still_need_the_parents_own_rights()
    {
        // 20:10 Thursday: 30 more minutes stays inside School nights, so logonHours already allows it.
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 20, 10, 0, TimeSpan.Zero));
        await ApplyScheduleAsync(_emma, bedtime: true);
        var hours = LogonHours(_emma);
        _directory.Object(_emma).DenyWrite.Add("logonHours");
        var session = await SignInAsync();
        var writes = _store.Writes;
        var extend = await SendAsync(FamilyOperations.Extend, new FamilyExtendRequest(session, _emma.ToString("D"), Minutes: 30));
        Assert.Equal(AdminErrorCodes.AccessDenied, extend.ErrorCode);
        // Checked before anything is saved, so the extension was never remembered, not even for a moment.
        Assert.Equal(writes, _store.Writes);
        Assert.Null(FamilyState.Parse(_store.Read()).Kids[_emma].ExtensionUntil);
        Assert.Equal(hours, LogonHours(_emma));

        // At bedtime the account is disabled already, so pausing it writes nothing.
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.True(Disabled(_emma));
        _directory.Object(_emma).DenyWrite.Add("userAccountControl");
        writes = _store.Writes;
        var pause = await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true));
        Assert.Equal(AdminErrorCodes.AccessDenied, pause.ErrorCode);
        Assert.Equal(writes, _store.Writes);
        var known = FamilyState.Parse(_store.Read()).Kids[_emma];
        Assert.False(known.Paused);
        Assert.True(known.AtBedtime);
    }

    [Fact]
    public async Task Ending_extra_time_leaves_hours_changed_outside_SHIP_alone()
    {
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 20, 40, 0, TimeSpan.Zero));
        await ApplyScheduleAsync(_emma);
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Extend, new FamilyExtendRequest(session, _emma.ToString("D"), Minutes: 30))).Success);

        var outside = new string('F', 40) + "00";
        _directory.Object(_emma).Values["logonHours"] = [outside];
        var refused = await SendAsync(FamilyOperations.EndExtension, new FamilyKidRequest(session, _emma.ToString("D")));
        Assert.Equal(FamilyErrorCodes.ExtensionRefused, refused.ErrorCode);
        Assert.Equal(outside, LogonHours(_emma));
    }

    [Fact]
    public async Task More_time_doesnt_change_who_the_week_s_rewrites_run_as()
    {
        _policy["Family:TimeZone"] = "America/Chicago";
        // Wednesday 10 March 2027, 20:40 in Chicago: the week before daylight saving time starts.
        _time.SetUtcNow(new DateTimeOffset(2027, 3, 11, 2, 40, 0, TimeSpan.Zero));
        await ApplyScheduleAsync(_emma);
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Extend, new FamilyExtendRequest(session, _emma.ToString("D"), Minutes: 30))).Success);

        // The parent takes the extension back, then stops being the kid's parent.
        _time.Advance(TimeSpan.FromMinutes(31));
        _directory.AdminCalls.Clear();
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal([$"modify {_emma} logonHours by {Pam}"], _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal)));
        _directory.Object(_emma).Values.Remove("manager");

        // Daylight saving time: the hours are written again as the admin who applied them.
        _time.SetUtcNow(new DateTimeOffset(2027, 3, 14, 12, 0, 0, TimeSpan.Zero));
        _directory.AdminCalls.Clear();
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal([$"modify {_emma} logonHours by jordan.langley"], _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal)));
        Assert.Null(FamilyState.Parse(_store.Read()).Kids[_emma].Problem);
    }

    [Fact]
    public async Task Bedtime_saves_that_it_disabled_a_kid_before_it_does()
    {
        await ApplyScheduleAsync(_emma, bedtime: true);
        _store.FailWrites = true;
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Empty(_directory.BedtimeCalls);
        Assert.False(Disabled(_emma));

        _store.FailWrites = false;
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 20, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.True(Disabled(_emma));
        Assert.True(FamilyState.Parse(_store.Read()).Kids[_emma].AtBedtime);

        _time.SetUtcNow(new DateTimeOffset(2026, 12, 18, 8, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.False(Disabled(_emma));
    }

    [Fact]
    public async Task Bedtime_never_claims_an_account_whose_disable_it_never_saved()
    {
        await ApplyScheduleAsync(_emma, bedtime: true);

        // The broker stopped after saving that bedtime was about to disable it, and an administrator disabled it meanwhile.
        var state = FamilyState.Parse(_store.Read());
        state.Kids[_emma].BedtimePending = true;
        _store.Write(state.ToJson());
        _directory.Object(_emma).Values["userAccountControl"] = ["514"];
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 5, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);

        _time.SetUtcNow(new DateTimeOffset(2026, 12, 18, 8, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Empty(_directory.BedtimeCalls);
        Assert.True(Disabled(_emma));
        var known = FamilyState.Parse(_store.Read()).Kids[_emma];
        Assert.False(known.AtBedtime);
        Assert.Equal(FamilyScheduler.PendingProblem, known.Problem);

        // The problem stays until someone enables the account, even when something else clears it meanwhile.
        var cleared = FamilyState.Parse(_store.Read());
        cleared.Kids[_emma].Problem = null;
        _store.Write(cleared.ToJson());
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal(FamilyScheduler.PendingProblem, FamilyState.Parse(_store.Read()).Kids[_emma].Problem);
        _directory.Object(_emma).Values["userAccountControl"] = ["512"];
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        known = FamilyState.Parse(_store.Read()).Kids[_emma];
        Assert.False(known.BedtimePending);
        Assert.Null(known.Problem);
    }

    [Fact]
    public async Task Bedtime_leaves_a_kid_disabled_while_its_hours_cant_be_worked_out()
    {
        await ApplyScheduleAsync(_emma, bedtime: true);
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.True(Disabled(_emma));

        // A parent gives more time, then one of its schedules is gone from the settings (here: renamed in what SHIP remembers).
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Extend, new FamilyExtendRequest(session, _emma.ToString("D"), Minutes: 30))).Success);
        var state = FamilyState.Parse(_store.Read());
        state.Kids[_emma].Schedules = ["School nights", "Holidays"];
        _store.Write(state.ToJson());

        _directory.BedtimeCalls.Clear();
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 5, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Empty(_directory.BedtimeCalls);

        _time.SetUtcNow(new DateTimeOffset(2026, 12, 18, 8, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Empty(_directory.BedtimeCalls);
        Assert.True(Disabled(_emma));
        var admin = await SignInAsync("jordan.langley");
        var overview = (await SendAsync(FamilyOperations.AdminOverview, admin)).PayloadAs<FamilyAdminOverview>()!;
        Assert.Equal(FamilyScheduler.ScheduleGoneProblem, Assert.Single(overview.Kids).Problem);
    }

    [Fact]
    public async Task Bedtime_stops_following_the_schedule_once_the_hours_are_changed_outside_SHIP()
    {
        await ApplyScheduleAsync(_emma, bedtime: true);
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 21, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.True(Disabled(_emma));

        // An administrator denies every hour in ADUC: the morning doesn't enable the account.
        _directory.Object(_emma).Values["logonHours"] = [new string('0', 42)];
        _directory.BedtimeCalls.Clear();
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 18, 8, 0, 0, TimeSpan.Zero));
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Empty(_directory.BedtimeCalls);
        Assert.True(Disabled(_emma));
        Assert.True(FamilyState.Parse(_store.Read()).Kids[_emma].HoursStopped);

        // Once an admin applies its hours again, bedtime enables what it disabled.
        await ApplyScheduleAsync(_emma, bedtime: true);
        await Scheduler.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal([$"enable {_emma:D}"], _directory.BedtimeCalls);
        Assert.False(Disabled(_emma));
    }

    [Fact]
    public async Task Unpausing_after_the_hours_were_changed_outside_SHIP_doesnt_hand_the_account_to_bedtime()
    {
        await ApplyScheduleAsync(_emma, bedtime: true);
        _time.SetUtcNow(new DateTimeOffset(2026, 12, 17, 22, 0, 0, TimeSpan.Zero));
        var session = await SignInAsync();
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), true))).Success);

        // An administrator allows every hour in ADUC, and the parent unpauses before the scheduler notices.
        _directory.Object(_emma).Values.Remove("logonHours");
        var unpaused = await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, _emma.ToString("D"), false));
        Assert.True(unpaused.Success, unpaused.ErrorMessage);
        Assert.False(Disabled(_emma));
        Assert.False(FamilyState.Parse(_store.Read()).Kids[_emma].AtBedtime);
    }

    /// <summary>The state in memory, with writes that can be made to fail like a full disk.</summary>
    [Fact]
    public async Task Kids_OUs_match_however_they_are_escaped_and_overlapping_ones_list_each_kid_once()
    {
        const string Home = @"OU=Kids\, Home," + FakeDirectory.DomainDn;
        _directory.AddOu(Home);
        _directory.AddOu("OU=Little," + Home);
        _directory.SearchesEachBase = true;
        _policy["Family:KidOus:0"] = @"OU=Kids\2C Home," + FakeDirectory.DomainDn;
        _policy["Family:KidOus:1"] = @"OU=Little,OU=Kids\2C Home," + FakeDirectory.DomainDn;
        var ann = _directory.AddKid(7, "Ann Parent", "ann", _pam.DistinguishedName, container: Home).Id;
        _directory.AddKid(8, "Bo Parent", "bo", _pam.DistinguishedName, container: "OU=Little," + Home);
        var session = await SignInAsync();

        var mine = await SendAsync(FamilyOperations.Mine, session);
        Assert.True(mine.Success, mine.ErrorMessage);
        Assert.Equal(["ann", "bo"], mine.PayloadAs<FamilyView>()!.Kids.Select(kid => kid.SamAccountName).Order());
        Assert.True((await SendAsync(FamilyOperations.Pause, new FamilyPauseRequest(session, ann.ToString("D"), true))).Success);
        Assert.True(Disabled(ann));

        var admin = await SignInAsync("jordan.langley");
        var overview = (await SendAsync(FamilyOperations.AdminOverview, admin)).PayloadAs<FamilyAdminOverview>()!;
        Assert.Equal(["ann", "bo"], overview.Kids.Select(kid => kid.SamAccountName).Order());
        Assert.All(overview.Kids, kid => Assert.Null(kid.Problem));
    }

    [Fact]
    public async Task The_pages_show_lockouts_and_hours_as_Active_Directory_has_them_now()
    {
        // An automatic lockout that ran out: lockoutTime stays set until the next sign-in, the computed flag doesn't.
        var emma = _directory.Object(_emma);
        emma.Values["lockoutTime"] = ["134100000000000000"];
        emma.Values["msDS-User-Account-Control-Computed"] = ["0"];
        emma.Values["logonHours"] = [new string('F', 40) + "00"];
        var session = await SignInAsync();
        var kid = (await SendAsync(FamilyOperations.Mine, session)).PayloadAs<FamilyView>()!.Kids.Single();
        Assert.False(kid.LockedOut);
        Assert.Equal(FamilyHoursMode.NotManaged, kid.Mode);
        Assert.True(kid.HoursSetElsewhere);

        emma.Values["msDS-User-Account-Control-Computed"] = ["16"];
        emma.Values.Remove("logonHours");
        kid = (await SendAsync(FamilyOperations.Mine, session)).PayloadAs<FamilyView>()!.Kids.Single();
        Assert.True(kid.LockedOut);
        Assert.False(kid.HoursSetElsewhere);
    }

    [Fact]
    public async Task A_kids_new_password_keeps_out_their_first_name_and_surname()
    {
        _policy["PasswordRules:RejectAccountNames"] = "true";
        _directory.Object(_emma).Values["givenName"] = ["Emmaline"];
        _directory.Object(_emma).Values["sn"] = ["Langley"];
        var session = await SignInAsync();

        var refused = await SendAsync(FamilyOperations.ResetPassword, new FamilyPasswordRequest(session, _emma.ToString("D"), "Langley-Otter-Lamp-47"));
        Assert.Equal(PasswordQualityErrorCodes.NotAllowed, refused.ErrorCode);
        Assert.Empty(_directory.ResetPasswords);
    }

    [Fact]
    public async Task Every_schedule_the_settings_hold_can_be_applied_at_once()
    {
        // The Family settings hold up to 20 schedules, and New kid applies them all.
        for (var i = 0; i < 20; i++)
        {
            _policy[$"Family:Schedules:{i}:Name"] = $"Hour {i}";
            _policy[$"Family:Schedules:{i}:Days"] = "Mon";
            _policy[$"Family:Schedules:{i}:From"] = $"{i:00}:00";
            _policy[$"Family:Schedules:{i}:To"] = $"{i + 1:00}:00";
        }

        var admin = await SignInAsync("jordan.langley");
        var response = await SendAsync(FamilyOperations.SetSchedule,
            new FamilyScheduleRequest(admin, _emma.ToString("D"), FamilyHoursMode.Schedule, [.. Enumerable.Range(0, 20).Select(i => $"Hour {i}")]));
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        Assert.Equal(20, response.PayloadAs<FamilyKid>()!.Schedules.Count);
    }

    private sealed class TestStore : IFamilyStore
    {
        private string? _text;

        public bool FailWrites { get; set; }

        /// <summary>How many times it was written (or tried).</summary>
        public int Writes { get; private set; }

        public string? Read() => _text;

        public void Write(string text)
        {
            Writes++;
            _text = FailWrites ? throw new IOException("The disk is full.") : text;
        }
    }
}
