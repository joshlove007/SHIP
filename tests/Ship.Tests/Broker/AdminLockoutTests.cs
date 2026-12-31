using System.Xml.Linq;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.AdminLockout;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminLockoutTests
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private static AdminUserSummary Bob => FakeDirectory.LockedBob.Summary;

    private static string Id(Guid id) => id.ToString("D");

    private DateTimeOffset Now => _time.GetUtcNow();

    private static readonly TimeSpan Lookback = TimeSpan.FromHours(24);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private IEnumerable<string> Events(int id) => _logs.GetSnapshot().Where(record => record.Id.Id == id).Select(record => record.Message);

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private async Task<AdminLockoutReport> SearchAsync(int? hours = null) =>
        await OkAsync<AdminLockoutReport>(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(await Broker.SignInAsync(_time), Id(Bob.Id), hours));

    private static SecurityEvent Event(int id, DateTimeOffset time, params (string Name, string Value)[] data) =>
        new(id, time, data.ToDictionary(item => item.Name, item => item.Value));

    private void Failure(DomainController dc, int id, int minutesAgo, params (string Name, string Value)[] data) =>
        _directory.AddSecurityEvent(dc, id, Now.AddMinutes(-minutesAgo), [("TargetUserName", Bob.SamAccountName), .. data]);

    [Fact]
    public void The_query_asks_for_the_four_events_of_the_last_hours_for_the_users_names_and_sid()
    {
        var names = LockoutQuery.Names("Bob.Locked", "Bob.Locked@example.test");
        var xpath = LockoutQuery.XPath(names, "S-1-5-21-100-200-300-2002", TimeSpan.FromHours(24));

        Assert.Equal(["Bob.Locked", "bob.locked", "BOB.LOCKED", "Bob.Locked@example.test", "bob.locked@example.test", "BOB.LOCKED@EXAMPLE.TEST"], names);
        // Everything is in the XPath, so the event log service filters; the window is relative to the DC's clock (24 hours
        // and five minutes for clock skew, in milliseconds).
        Assert.Equal(
            "*[System[(EventID=4740 or EventID=4771 or EventID=4776 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86700000]]] and " +
            "*[EventData[Data[@Name='TargetUserName']='Bob.Locked' or Data[@Name='TargetUserName']='bob.locked' or Data[@Name='TargetUserName']='BOB.LOCKED' or " +
            "Data[@Name='TargetUserName']='Bob.Locked@example.test' or Data[@Name='TargetUserName']='bob.locked@example.test' or " +
            "Data[@Name='TargetUserName']='BOB.LOCKED@EXAMPLE.TEST' or Data[@Name='TargetSid']='S-1-5-21-100-200-300-2002' or " +
            "Data[@Name='TargetUserSid']='S-1-5-21-100-200-300-2002']]",
            xpath);
        Assert.DoesNotContain("TargetSid", LockoutQuery.XPath(names, "S-1-5-21-1') or (1=1", Lookback), StringComparison.Ordinal);
        Assert.Contains("&lt;= 86700000", LockoutQuery.Structured(xpath), StringComparison.Ordinal);
    }

    [Theory]
    // The portal's 60 second lockout request: 35 seconds of waiting (30 of reading).
    [InlineData(60, 0, 35)]
    // Less when the request is shorter (an older portal's 30 seconds) or the broker already spent part of it: what's left,
    // less the time the answer needs to get back.
    [InlineData(30, 0, 25)]
    [InlineData(60, 30, 25)]
    // Nothing left: no DC is read at all.
    [InlineData(3, 0, 0)]
    [InlineData(60, 60, 0)]
    [InlineData(60, 90, 0)]
    public void A_search_waits_about_30_seconds_but_never_past_the_requests_lifetime(int lifetime, int spent, int waited)
    {
        Assert.Equal(TimeSpan.FromSeconds(waited), AdminLockoutSourcesOperation.Waited(TimeSpan.FromSeconds(lifetime), TimeSpan.FromSeconds(spent)));
        Assert.Equal(TimeSpan.FromSeconds(30), AdminLockoutSourcesOperation.ReadingTime(TimeSpan.FromSeconds(35)));
    }

    [Theory]
    [InlineData("o'brien", "\"o'brien\"")]
    [InlineData("say\"hi", "'say\"hi'")]
    [InlineData("a&b<c>", "'a&b<c>'")]
    [InlineData("both'\"", null)]
    [InlineData("bad\nname", null)]
    public void Names_become_literals_in_the_quote_they_lack_or_are_left_out(string name, string? literal) =>
        Assert.Equal(literal, LockoutQuery.Literal(name));

    [Fact]
    public void The_structured_query_escapes_the_xpath_so_the_event_log_reads_it_back_unchanged()
    {
        var xpath = LockoutQuery.XPath(LockoutQuery.Names("o'brien&co", "<x>\"y\"@example.test"), null, Lookback);

        var structured = LockoutQuery.Structured(xpath);
        var select = XDocument.Parse(structured).Descendants("Select").Single();

        Assert.Equal(xpath, select.Value);
        Assert.Equal("Security", select.Attribute("Path")!.Value);
        Assert.Contains("Data[@Name='TargetUserName']=\"o'brien&co\"", xpath, StringComparison.Ordinal);
        Assert.Contains("Data[@Name='TargetUserName']='<x>\"y\"@example.test'", xpath, StringComparison.Ordinal);
        Assert.DoesNotContain("<x>", structured, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => LockoutQuery.XPath(LockoutQuery.Names("a'\"b", null), "not a sid", Lookback));
    }

    [Fact]
    public void Events_count_for_the_user_by_sid_where_they_have_one_and_by_name_otherwise()
    {
        var sid = Bob.Sid;
        bool About(SecurityEvent item) => LockoutQuery.IsAbout(item, Bob.SamAccountName, Bob.UserPrincipalName, sid);

        Assert.True(About(Event(4740, Now, ("TargetUserName", "bob.locked"), ("TargetSid", sid))));
        Assert.True(About(Event(4776, Now, ("TargetUserName", "BOB.LOCKED@EXAMPLE.TEST"))));
        Assert.True(About(Event(4625, Now, ("TargetUserName", "Bob.Locked"), ("TargetUserSid", "S-1-0-0"))));
        Assert.False(About(Event(4771, Now, ("TargetUserName", "bob.locked"), ("TargetSid", "S-1-5-21-9-9-9-2002"))));
        Assert.False(About(Event(4776, Now, ("TargetUserName", "bob.lockedx"))));
        Assert.False(About(Event(4776, Now)));
    }

    [Fact]
    public void Attempts_are_grouped_by_source_with_counts_the_last_time_seen_and_a_hint()
    {
        var dc = FakeDirectory.Pdc.Name;
        var attempts = new[]
        {
            Event(4740, Now.AddMinutes(-5), ("TargetDomainName", "phone-jordan")),
            Event(4776, Now.AddMinutes(-6), ("Workstation", "PHONE-JORDAN"), ("Status", "0xC000006A")),
            Event(4776, Now.AddMinutes(-9), ("Workstation", "\\\\Phone-Jordan"), ("Status", "0xc000006a")),
            Event(4776, Now.AddMinutes(-4), ("Workstation", "PHONE-JORDAN"), ("Status", "0xC0000234")),
            Event(4776, Now.AddMinutes(-3), ("Workstation", "PHONE-JORDAN"), ("Status", "0x0")),
            Event(4771, Now.AddMinutes(-20), ("IpAddress", "::ffff:192.168.1.50"), ("Status", "0x18")),
            Event(4771, Now.AddMinutes(-30), ("IpAddress", "192.168.1.50"), ("Status", "0x18")),
            Event(4625, Now.AddMinutes(-40), ("WorkstationName", "ws01"), ("IpAddress", "192.168.1.60"), ("Status", "0xC000006D"), ("SubStatus", "0xC000006A"), ("LogonType", "4")),
            Event(4771, Now.AddMinutes(-50), ("IpAddress", "::1"), ("Status", "0x18")),
            Event(4625, Now.AddMinutes(-60), ("WorkstationName", "-"), ("IpAddress", "-"), ("Status", "0xC000006D"), ("SubStatus", "0xC000006A"), ("LogonType", "3")),
        }.Select(item => LockoutSources.Classify(item, dc)).OfType<LockoutAttempt>().ToList();

        var (sources, more) = LockoutSources.Group(attempts, [dc]);

        Assert.Equal(9, attempts.Count);
        Assert.Equal(0, more);
        Assert.Equal(["PHONE-JORDAN", "192.168.1.50", "WS01", "DC1.EXAMPLE.TEST", "Unknown"], sources.Select(source => source.Source));
        var phone = sources[0];
        Assert.Equal((1, 2, 1, 0), (phone.Lockouts, phone.WrongPasswords, phone.WhileLocked, phone.OtherFailures));
        Assert.Equal((Now.AddMinutes(-9), Now.AddMinutes(-4)), (phone.FirstSeen, phone.LastSeen));
        Assert.Equal([dc], phone.DomainControllers);
        Assert.Contains("old saved password on PHONE-JORDAN", phone.Hint, StringComparison.Ordinal);
        Assert.Equal(["NTLM: tried while locked out or disabled", "Locked out", "NTLM: wrong password", "NTLM: wrong password"], phone.Recent.Select(item => item.Detail));
        Assert.Equal(AdminLockoutSourceKind.Address, sources[1].Kind);
        Assert.Contains("Kerberos", sources[1].Hint, StringComparison.Ordinal);
        Assert.Contains("scheduled task on WS01", sources[2].Hint, StringComparison.Ordinal);
        Assert.Equal("Scheduled task sign-in: wrong password", sources[2].Recent[0].Detail);
        Assert.Contains("itself", sources[3].Hint, StringComparison.Ordinal);
        Assert.Equal(AdminLockoutSourceKind.Unknown, sources[4].Kind);
    }

    [Fact]
    public void A_report_lists_at_most_fifty_sources_and_twenty_events_each()
    {
        var attempts = Enumerable.Range(0, 60)
            .SelectMany(source => Enumerable.Range(0, source == 0 ? 30 : 1).Select(index =>
                Event(4776, Now.AddMinutes(-index), ("Workstation", $"PC{source:D2}"), ("Status", "0xC000006A"))))
            .Select(item => LockoutSources.Classify(item, "dc1"))
            .OfType<LockoutAttempt>();

        var (sources, more) = LockoutSources.Group(attempts, ["dc1"]);

        Assert.Equal((LockoutSources.MaxSources, 10), (sources.Count, more));
        Assert.Equal(30, sources[0].WrongPasswords);
        Assert.Equal(LockoutSources.RecentPerSource, sources[0].Recent.Count);
    }

    [Fact]
    public void Names_from_the_events_are_cut_short_and_lose_control_characters()
    {
        var attempt = LockoutSources.Classify(Event(4776, Now, ("Workstation", "PC\u0007" + new string('X', 200)), ("Status", "0xC000006A")), "dc1")!;

        Assert.Equal(LockoutSources.MaxSourceLength, attempt.Source.Length);
        Assert.DoesNotContain('\u0007', attempt.Source);
    }

    [Fact]
    public async Task Sign_ins_come_from_every_dc_with_the_newest_and_where_it_came_from()
    {
        _directory.SetSignIn(FakeDirectory.Pdc, Bob.Id, lastLogon: Now.AddDays(-3), badPwdCount: 5, badPasswordTime: Now.AddMinutes(-4), lockoutTime: Now.AddMinutes(-4),
            lastLogonTimestamp: Now.AddDays(-12));
        _directory.SetSignIn(FakeDirectory.OtherDc, Bob.Id, lastLogon: Now.AddHours(-2), badPwdCount: 0, lastLogonTimestamp: Now.AddDays(-12));
        var session = await Broker.SignInAsync(_time);

        var activity = await OkAsync<AdminSignInActivity>(AdminLockoutOperations.SignIns, new AdminUserRequest(session, Id(Bob.Id)));

        Assert.Equal((Now.AddHours(-2), FakeDirectory.OtherDc.Name), (activity.LastSignIn, activity.LastSignInDomainController));
        Assert.Equal(Now.AddDays(-12), activity.LastLogonTimestamp);
        Assert.Equal(
            [
                new AdminDomainControllerSignIn(FakeDirectory.Pdc.Name, true, null, Now.AddDays(-3), 5, Now.AddMinutes(-4), Now.AddMinutes(-4)),
                new AdminDomainControllerSignIn(FakeDirectory.OtherDc.Name, false, null, Now.AddHours(-2), 0, null, null),
            ],
            activity.DomainControllers);
        Assert.Empty(activity.Hidden);
        Assert.Equal(24, activity.LookbackHours);
    }

    [Fact]
    public async Task A_dc_that_fails_hangs_or_lacks_the_user_is_shown_as_such_and_the_rest_still_count()
    {
        var start = Now;
        var third = new DomainController("dc3.example.test", false, false);
        var fourth = new DomainController("dc4.example.test", false, false);
        _directory.DomainControllers.AddRange([third, fourth]);
        _directory.SetSignIn(FakeDirectory.Pdc, Bob.Id, lastLogon: start.AddDays(-3));
        _directory.SetSignIn(fourth, Bob.Id, lastLogon: start.AddDays(-1));
        _directory.FailingDcs.Add(FakeDirectory.OtherDc.Name);
        _directory.HangingDcs.Add(third.Name);
        var session = await Broker.SignInAsync(_time);

        var pending = SendAsync(AdminLockoutOperations.SignIns, new AdminUserRequest(session, Id(Bob.Id)));
        await TestBroker.AdvanceUntilDoneAsync(_time, TimeSpan.FromSeconds(30), pending);
        var response = await pending;

        Assert.True(response.Success, response.ErrorMessage);
        var activity = response.PayloadAs<AdminSignInActivity>()!;
        Assert.Equal((start.AddDays(-1), fourth.Name), (activity.LastSignIn, activity.LastSignInDomainController));
        Assert.Equal(
            [null, "It couldn't be reached.", "It didn't answer in time.", null],
            activity.DomainControllers.Select(dc => dc.Problem));
        Assert.Equal(2, Events(7624).Count());
        Assert.Contains(Events(7624), message => message.Contains("dc2.example.test", StringComparison.Ordinal) && message.Contains("LDAP server is unavailable", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Attributes_the_policy_hides_are_never_asked_for()
    {
        _policy["Admin:HiddenAttributes:0"] = "badPasswordTime";
        _directory.SetSignIn(FakeDirectory.Pdc, Bob.Id, lastLogon: Now.AddDays(-3), badPasswordTime: Now.AddMinutes(-4));
        var session = await Broker.SignInAsync(_time);

        var activity = await OkAsync<AdminSignInActivity>(AdminLockoutOperations.SignIns, new AdminUserRequest(session, Id(Bob.Id)));

        Assert.Equal(["badPasswordTime"], activity.Hidden);
        Assert.Null(activity.DomainControllers[0].BadPasswordTime);
        Assert.All(_directory.SignInReads, read => Assert.DoesNotContain("badPasswordTime", read, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Nothing_is_read_for_non_admins_in_direct_ldap_mode_when_turned_off_or_for_users_the_admin_cant_see()
    {
        var session = await Broker.SignInAsync(_time);
        async Task<string?[]> CodesAsync(string target) =>
        [
            (await SendAsync(AdminLockoutOperations.SignIns, new AdminUserRequest(session, target))).ErrorCode,
            (await SendAsync(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(session, target))).ErrorCode,
        ];

        Assert.All(await CodesAsync(Id(Guid.NewGuid())), code => Assert.Equal(AdminErrorCodes.NotFound, code));
        _directory.ObjectsAvailable = false;
        Assert.All(await CodesAsync(Id(Bob.Id)), code => Assert.Equal(AdminErrorCodes.ObjectsUnavailable, code));
        _directory.ObjectsAvailable = true;
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        Assert.All(await CodesAsync(Id(Bob.Id)), code => Assert.Equal(AdminErrorCodes.NotAdmin, code));
        _directory.GroupMembers[FakeDirectory.AdminGroup].Add(FakeDirectory.Jordan.Sid);
        _policy["AdminLockout:Enabled"] = "false";
        _broker = null;
        session = await Broker.SignInAsync(_time);
        Assert.All(await CodesAsync(Id(Bob.Id)), code => Assert.Equal(AdminLockoutErrorCodes.Disabled, code));

        Assert.Empty(_directory.SignInReads);
        Assert.Empty(_directory.SecurityLogReads);
    }

    [Theory]
    [InlineData(SecurityLogAccess.Denied)]
    [InlineData(SecurityLogAccess.Unknown)]
    public async Task An_admin_who_cant_read_the_security_log_or_might_not_is_refused_before_anything_is_read(SecurityLogAccess access)
    {
        _directory.LogAccess = access;
        Failure(FakeDirectory.Pdc, 4740, 5, ("TargetDomainName", "PHONE-JORDAN"));
        var session = await Broker.SignInAsync(_time);

        var response = await SendAsync(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(session, Id(Bob.Id)));

        Assert.Equal(AdminLockoutErrorCodes.SecurityLogDenied, response.ErrorCode);
        Assert.Contains("Event Log Readers", response.ErrorMessage ?? string.Empty, StringComparison.Ordinal);
        Assert.Empty(_directory.SecurityLogReads);
        Assert.Single(Events(7621));
        Assert.Empty(Events(7620));
    }

    [Fact]
    public async Task When_every_log_refuses_the_admin_is_told_they_cant_read_it()
    {
        _directory.SecurityLogStatuses[FakeDirectory.Pdc.Name] = SecurityLogStatus.AccessDenied;
        var session = await Broker.SignInAsync(_time);

        var response = await SendAsync(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(session, Id(Bob.Id)));

        Assert.Equal(AdminLockoutErrorCodes.SecurityLogDenied, response.ErrorCode);
        Assert.Empty(Events(7620));
    }

    [Fact]
    public async Task A_search_reads_the_pdc_as_the_admin_for_the_users_events_only_and_is_recorded()
    {
        Failure(FakeDirectory.Pdc, 4740, 5, ("TargetSid", Bob.Sid), ("TargetDomainName", "PHONE-JORDAN"));
        Failure(FakeDirectory.Pdc, 4776, 6, ("Workstation", "PHONE-JORDAN"), ("Status", "0xC000006A"));
        _directory.AddSecurityEvent(FakeDirectory.Pdc, 4776, Now.AddMinutes(-7), ("TargetUserName", "ann.example"), ("Workstation", "ANNS-PC"), ("Status", "0xC000006A"));
        _directory.AddSecurityEvent(FakeDirectory.Pdc, 4740, Now.AddMinutes(-8), ("TargetUserName", Bob.SamAccountName), ("TargetSid", "S-1-5-21-9-9-9-2002"), ("TargetDomainName", "ELSEWHERE"));
        Failure(FakeDirectory.OtherDc, 4771, 9, ("IpAddress", "192.168.1.50"), ("Status", "0x18"));

        var report = await SearchAsync();

        var read = Assert.Single(_directory.SecurityLogReads);
        Assert.Equal((FakeDirectory.Pdc.Name, FakeDirectory.Jordan.SamAccountName, 5000), (read.Dc, read.Admin, read.MaxEvents));
        var select = XDocument.Parse(read.Query).Descendants("Select").Single().Value;
        Assert.Equal(LockoutQuery.XPath(LockoutQuery.Names(Bob.SamAccountName, Bob.UserPrincipalName), Bob.Sid, TimeSpan.FromHours(24)), select);
        var source = Assert.Single(report.Sources);
        Assert.Equal(("PHONE-JORDAN", 1, 1), (source.Source, source.Lockouts, source.WrongPasswords));
        Assert.Equal([new AdminLockoutLogRead(FakeDirectory.Pdc.Name, true, 2, false, null)], report.Logs);
        Assert.Equal((24, 4, false), (report.Hours, report.EventsRead, report.Truncated));
        Assert.Equal((Now.AddHours(-24), Now), (report.From, report.To));
        var audit = Assert.Single(Events(7620));
        Assert.Contains("bob.locked", audit, StringComparison.Ordinal);
        Assert.DoesNotContain("PHONE-JORDAN", audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Every_dc_is_read_when_the_policy_says_so_with_the_most_events_shared_between_them()
    {
        _policy["AdminLockout:AllDomainControllers"] = "true";
        _policy["AdminLockout:MaxEvents"] = "101";
        for (var i = 0; i < 60; i++)
        {
            Failure(FakeDirectory.Pdc, 4776, i, ("Workstation", "PC1"), ("Status", "0xC000006A"));
            Failure(FakeDirectory.OtherDc, 4771, i, ("IpAddress", "192.168.1.50"), ("Status", "0x18"));
        }

        var report = await SearchAsync();

        // Every DC fills its share, and the shares add up to MaxEvents exactly: the PDC emulator gets the one left over.
        Assert.Equal([(FakeDirectory.Pdc.Name, 51), (FakeDirectory.OtherDc.Name, 50)], _directory.SecurityLogReads.OrderBy(read => read.Dc).Select(read => (read.Dc, read.MaxEvents)));
        Assert.All(_directory.SecurityLogReads, read => Assert.True(read.TimeLimit <= AdminLockoutSourcesOperation.TimeLimit));
        Assert.Equal([(FakeDirectory.Pdc.Name, 51, true), (FakeDirectory.OtherDc.Name, 50, true)], report.Logs.Select(log => (log.Name, log.Events, log.Truncated)));
        Assert.True(report.Truncated);
        Assert.False(report.MoreDomainControllers);
        Assert.Equal(101, report.EventsRead);
        Assert.Equal(["PC1", "192.168.1.50"], report.Sources.Select(source => source.Source));
        Assert.Equal(2, Events(7622).Count());
    }

    [Theory]
    [InlineData(101, 50)]
    [InlineData(5000, 3)]
    [InlineData(100, 1)]
    public void The_shares_of_the_most_events_add_up_to_it_exactly(int maxEvents, int count)
    {
        var shares = AdminLockoutSourcesOperation.Shares(maxEvents, count);

        Assert.Equal(count, shares.Length);
        Assert.Equal(maxEvents, shares.Sum());
        Assert.True(shares.Max() - shares.Min() <= 1);
        Assert.Equal(shares.Max(), shares[0]);
    }

    [Fact]
    public async Task A_search_of_every_dc_says_when_the_domain_has_more_than_it_reads()
    {
        _policy["AdminLockout:AllDomainControllers"] = "true";
        _directory.DomainControllers.AddRange(Enumerable.Range(3, AdminLockoutActions.MaxDomainControllers - 1)
            .Select(i => new DomainController(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"dc{i:D2}.example.test"), false, false)));

        var all = await SearchAsync();
        _policy["AdminLockout:AllDomainControllers"] = "false";
        _broker = null;
        var pdcOnly = await SearchAsync();

        Assert.Equal(AdminLockoutActions.MaxDomainControllers, all.Logs.Count);
        Assert.True(all.MoreDomainControllers);
        Assert.False(pdcOnly.MoreDomainControllers);
    }

    [Fact]
    public async Task A_dc_whose_log_fails_is_reported_and_the_others_still_count()
    {
        _policy["AdminLockout:AllDomainControllers"] = "true";
        _directory.FailingDcs.Add(FakeDirectory.OtherDc.Name);
        Failure(FakeDirectory.Pdc, 4740, 5, ("TargetDomainName", "PHONE-JORDAN"));

        var report = await SearchAsync();

        Assert.Equal([null, "It couldn't be reached."], report.Logs.Select(log => log.Problem));
        Assert.Equal("PHONE-JORDAN", Assert.Single(report.Sources).Source);
        Assert.Contains(Events(7622), message => message.Contains("dc2.example.test", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_hours_are_kept_within_the_policy_and_events_from_before_are_left_out()
    {
        _policy["AdminLockout:LookbackHours"] = "4";
        Failure(FakeDirectory.Pdc, 4740, 90, ("TargetDomainName", "RECENT"));
        Failure(FakeDirectory.Pdc, 4740, 5 * 60, ("TargetDomainName", "OLD"));
        var session = await Broker.SignInAsync(_time);

        var widest = await SearchAsync(hours: 168);
        var narrow = await SearchAsync(hours: 1);
        var invalid = await Task.WhenAll(
            SendAsync(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(session, Id(Bob.Id), 0)),
            SendAsync(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(session, Id(Bob.Id), 169)));

        Assert.Equal((4, Now.AddHours(-4)), (widest.Hours, widest.From));
        Assert.Equal(["RECENT"], widest.Sources.Select(source => source.Source));
        Assert.Equal(1, narrow.Hours);
        Assert.Empty(narrow.Sources);
        Assert.All(invalid, response => Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode));
    }

    [Fact]
    public async Task Without_a_known_pdc_only_a_search_of_every_dc_can_run()
    {
        _directory.PdcKnown = false;
        Failure(FakeDirectory.OtherDc, 4740, 5, ("TargetDomainName", "PHONE-JORDAN"));
        var session = await Broker.SignInAsync(_time);

        var refused = await SendAsync(AdminLockoutOperations.FindSources, new AdminLockoutSearchRequest(session, Id(Bob.Id)));
        _directory.DomainControllersReadable = false;
        var unknown = await SendAsync(AdminLockoutOperations.SignIns, new AdminUserRequest(session, Id(Bob.Id)));

        Assert.Equal(AdminLockoutErrorCodes.DomainControllersUnknown, refused.ErrorCode);
        Assert.Equal(AdminLockoutErrorCodes.DomainControllersUnknown, unknown.ErrorCode);
        Assert.Empty(_directory.SecurityLogReads);
    }

    [Fact]
    public async Task Only_two_searches_run_at_once()
    {
        var release = new TaskCompletionSource();
        _directory.BeforeSecurityLogRead = () => release.Task;
        var session = await Broker.SignInAsync(_time);
        AdminLockoutSearchRequest Request() => new(session, Id(Bob.Id));

        var first = SendAsync(AdminLockoutOperations.FindSources, Request());
        var second = SendAsync(AdminLockoutOperations.FindSources, Request());
        while (_directory.SecurityLogReads.Count < 2)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        var third = await SendAsync(AdminLockoutOperations.FindSources, Request());
        release.SetResult();

        Assert.Equal(AdminLockoutErrorCodes.Busy, third.ErrorCode);
        Assert.True((await first).Success);
        Assert.True((await second).Success);
        Assert.True((await SendAsync(AdminLockoutOperations.FindSources, Request())).Success);
    }
}
