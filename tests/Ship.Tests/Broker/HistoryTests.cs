using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.History;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Microsoft.Extensions.Time.Testing;

namespace Ship.Tests.Broker;

public sealed class HistoryTests : IDisposable
{
    private static readonly Guid Dc01Invocation = FakeDirectory.Dc01Invocation;
    private static readonly Guid AnnId = FakeDirectory.Ann.Summary.Id;
    private static readonly Guid BobId = FakeDirectory.LockedBob.Summary.Id;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeAuditLog _log;
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    public HistoryTests() => _log = new FakeAuditLog(_time);

    public void Dispose() => _log.Dispose();

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, services: _log.Register);

    private DateTimeOffset Now => _time.GetUtcNow();

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    [Fact]
    public async Task Attribute_history_reads_the_metadata_as_the_admin_and_never_a_secret()
    {
        _policy["Admin:HiddenAttributes:0"] = "employeeNumber";
        var set = Now.AddDays(-3);
        _directory.Object(AnnId).Values["msDS-ReplAttributeMetaData"] =
        [
            FakeDirectory.AttributeMetadata("description", 3, Now.AddDays(-10)),
            FakeDirectory.AttributeMetadata("unicodePwd", 5, set),
            FakeDirectory.AttributeMetadata("ntPwdHistory", 5, set),
            FakeDirectory.AttributeMetadata("supplementalCredentials", 6, set.AddSeconds(1)),
            FakeDirectory.AttributeMetadata("pwmOtpSecret", 2, Now.AddDays(-20)),
            FakeDirectory.AttributeMetadata("employeeNumber", 1, Now.AddDays(-30)),
            """<!DOCTYPE x [<!ENTITY e "description">]><DS_REPL_ATTR_META_DATA><pszAttributeName>&e;</pszAttributeName><dwVersion>1</dwVersion></DS_REPL_ATTR_META_DATA>""",
        ];
        var session = await Broker.SignInAsync(_time);

        var history = await OkAsync<AdminAttributeHistory>(AdminHistoryOperations.Attributes, new AdminObjectRequest(session, AnnId.ToString("D")));

        var password = Assert.Single(history.Attributes, change => change.Kind == AdminAttributeChangeKind.Password);
        Assert.Equal(new AdminAttributeChange("unicodePwd", AdminAttributeChangeKind.Password, set.AddSeconds(1), 5, "DC01", Dc01Invocation), password);
        Assert.Equal(new AdminAttributeChange("description", AdminAttributeChangeKind.Value, Now.AddDays(-10), 3, "DC01", Dc01Invocation),
            history.Attributes.Single(change => change.Attribute == "description"));
        Assert.Equal(AdminAttributeChangeKind.Secret, history.Attributes.Single(change => change.Attribute == "pwmOtpSecret").Kind);
        Assert.DoesNotContain(history.Attributes, change => change.Attribute is "employeeNumber" or "ntPwdHistory" or "supplementalCredentials");
        Assert.Equal(1, history.Unreadable);
        // Only the metadata was asked for: never a password, a secret or the hidden attribute.
        Assert.DoesNotContain(_directory.RequestedAttributes, name => name is "unicodePwd" or "pwmOtpSecret" or "employeeNumber");
        Assert.Contains(_log.Records, record => record.EventId == 7505);
        var viewed = Assert.Single(_log.Records, record => record.EventId == 7502);
        Assert.Contains("ann.example", viewed.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Linked_values_show_what_was_added_and_removed_and_by_which_domain_controller()
    {
        var removedDc = "CN=NTDS Settings\\0ADEL:0f0f0f0f-0000-0000-0000-000000000000,CN=OLDDC,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=example,DC=test";
        _directory.Object(FakeDirectory.StaffGroupId).Values["msDS-ReplValueMetaData"] =
        [
            FakeDirectory.ValueMetadata("member", $"<GUID={AnnId:D}>;{FakeDirectory.Ann.DistinguishedName}", 1, Now.AddDays(-40), null, Now.AddDays(-40)),
            FakeDirectory.ValueMetadata("member", "CN=Carl Gone\\0ADEL:aaaaaaaa-0000-0000-0000-000000000000,CN=Deleted Objects,DC=example,DC=test", 2, Now.AddDays(-90), Now.AddDays(-5), Now.AddDays(-5), removedDc),
        ];
        var session = await Broker.SignInAsync(_time);

        var history = await OkAsync<AdminAttributeHistory>(AdminHistoryOperations.Attributes, new AdminObjectRequest(session, FakeDirectory.StaffGroupId.ToString("D")));

        var removed = history.Values[0];
        Assert.True(removed.Removed);
        Assert.Equal("Carl Gone (deleted)", removed.Value!.Name);
        Assert.Equal(Now.AddDays(-5), removed.RemovedAt);
        Assert.Equal("OLDDC (removed)", removed.Server);
        var added = history.Values[1];
        Assert.False(added.Removed);
        Assert.Equal(AnnId, added.Value!.Id);
        Assert.Equal(Now.AddDays(-40), added.Added);
        Assert.Equal("DC01", added.Server);
    }

    [Theory]
    [InlineData("<DS_REPL_ATTR_META_DATA><pszAttributeName>description</pszAttributeName><dwVersion>1</dwVersion></DS_REPL_ATTR_META_DATA><DS_REPL_ATTR_META_DATA/>")]
    [InlineData("<DS_REPL_ATTR_META_DATA><pszAttributeName>description</pszAttributeName><pszAttributeName>title</pszAttributeName><dwVersion>1</dwVersion></DS_REPL_ATTR_META_DATA>")]
    [InlineData("<DS_REPL_ATTR_META_DATA><pszAttributeName><b>description</b></pszAttributeName><dwVersion>1</dwVersion></DS_REPL_ATTR_META_DATA>")]
    [InlineData("<DS_REPL_ATTR_META_DATA><pszAttributeName>description</pszAttributeName><dwVersion>-1</dwVersion></DS_REPL_ATTR_META_DATA>")]
    [InlineData("<DS_REPL_ATTR_META_DATA><pszAttributeName>description</pszAttributeName><dwVersion>1</dwVersion><ftimeLastOriginatingChange>soon</ftimeLastOriginatingChange></DS_REPL_ATTR_META_DATA>")]
    [InlineData("<DS_REPL_ATTR_META_DATA><dwVersion>1</dwVersion></DS_REPL_ATTR_META_DATA>")]
    [InlineData("<DS_REPL_VALUE_META_DATA><pszAttributeName>member</pszAttributeName><dwVersion>1</dwVersion></DS_REPL_VALUE_META_DATA>")]
    [InlineData("""<?xml version="1.0"?><!DOCTYPE d SYSTEM "http://example.test/x.dtd"><DS_REPL_ATTR_META_DATA><pszAttributeName>description</pszAttributeName><dwVersion>1</dwVersion></DS_REPL_ATTR_META_DATA>""")]
    public void Metadata_that_is_not_what_active_directory_writes_is_not_guessed_at(string xml)
    {
        Assert.Null(ReplicationMetadata.ParseAttribute(System.Text.Encoding.UTF8.GetBytes(xml)));
    }

    [Fact]
    public async Task Attribute_history_is_refused_when_turned_off_without_the_broker_and_for_non_admins()
    {
        var session = await Broker.SignInAsync(_time);
        var request = new AdminObjectRequest(session, AnnId.ToString("D"));

        _directory.ObjectsAvailable = false;
        var direct = await SendAsync(AdminHistoryOperations.Attributes, request);
        _directory.ObjectsAvailable = true;
        _policy["Admin:Group"] = "Other Admins";
        _broker = null;
        var notAdmin = await SendAsync(AdminHistoryOperations.Attributes, new AdminObjectRequest(await Broker.SignInAsync(_time), AnnId.ToString("D")));
        _policy["Admin:Group"] = FakeDirectory.AdminGroup;
        _policy["History:AttributeHistory"] = "false";
        _broker = null;
        var off = await SendAsync(AdminHistoryOperations.Attributes, new AdminObjectRequest(await Broker.SignInAsync(_time), AnnId.ToString("D")));

        Assert.Equal(AdminHistoryErrorCodes.HistoryUnavailable, direct.ErrorCode);
        Assert.Contains("direct LDAP", direct.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.NotAdmin, notAdmin.ErrorCode);
        Assert.Equal(AdminHistoryErrorCodes.HistoryDisabled, off.ErrorCode);
        Assert.DoesNotContain(_directory.RequestedAttributes, name => name.StartsWith("msDS-Repl", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Events_carry_who_and_what_so_an_objects_activity_finds_them()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(1));
        Assert.True((await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, BobId.ToString("D")))).Success);
        _time.Advance(TimeSpan.FromMinutes(1));
        Assert.True((await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, AnnId.ToString("D")))).Success);
        // A message can hold what someone typed; only the scope lines say what an event is about.
        _log.Add(1002, AuditLogLevel.Warning, $"Category: Ship.Broker.Core.Passwords.PasswordSignInOperation\nEventId: 1002\n\nSign-in refused for {BobId:D}: no such user.\nTargets: {BobId:D}");

        var bob = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Target: BobId.ToString("D")));
        var byJordan = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Actor: "JORDAN", Feature: "signin"));

        var unlocked = Assert.Single(bob.Events);
        Assert.Equal(7001, unlocked.EventId);
        Assert.Equal("jordan.langley", unlocked.Actor);
        Assert.Equal(FakeDirectory.Jordan.Sid, unlocked.ActorSid);
        Assert.Equal(AdminOperations.Unlock, unlocked.Operation);
        Assert.Equal([BobId.ToString("D"), FakeDirectory.LockedBob.Summary.Sid], unlocked.Objects);
        Assert.Equal(AdminActivityOutcome.Succeeded, unlocked.Outcome);
        Assert.Equal("admin", unlocked.Feature);
        Assert.Equal(FakeDirectory.LockedBob.Summary.Id, bob.Target!.Id);
        Assert.Equal(1, bob.Total);
        // Jordan's own sign-in: the account the password was checked for is the target, and then the actor.
        var signedIn = Assert.Single(byJordan.Events);
        Assert.Equal(1001, signedIn.EventId);
        Assert.Equal([FakeDirectory.Jordan.Sid], signedIn.Objects);
        // Each look is recorded, and looking at Bob's activity doesn't make it activity about Bob.
        var looks = _log.Records.Where(record => record.EventId == 7500).Select(record => ActivityLog.ToEvent(record)).ToList();
        Assert.Equal(2, looks.Count);
        Assert.Contains(looks, look => look.Message.Contains("about bob.locked", StringComparison.Ordinal) && look.Objects.Count == 0);
    }

    [Fact]
    public async Task Restores_and_password_policies_name_who_acted_and_on_what()
    {
        _directory.MarkDeleted(AnnId, Now.AddDays(-1));
        var jordan = await Broker.SignInAsync(_time);

        await OkAsync<AdminRestoreResult>(RecycleBinOperations.Restore, new AdminRestoreRequest(jordan, AnnId.ToString("D")));
        var strict = new PasswordSettings(14, true, false, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(60), 5, null, TimeSpan.FromMinutes(30));
        var pso = (await OkAsync<PasswordSettingsCreated>(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(jordan, "Staff", new PasswordSettingsValues(20, null, strict)))).Id!.Value;
        await OkAsync<PasswordSettingsDetails>(PasswordPolicyOperations.ChangeAppliesTo, new PasswordSettingsAppliesToRequest(jordan, pso.ToString("D"), [AnnId.ToString("D")], true));

        AdminActivityEvent Event(int id) => ActivityLog.ToEvent(_log.Records.Single(record => record.EventId == id));
        var restored = Event(7450);
        Assert.Equal(("jordan.langley", AnnId.ToString("D")), (restored.Actor, restored.Objects[0]));
        Assert.Equal(("jordan.langley", pso.ToString("D")), (Event(7480).Actor, Event(7480).Objects[0]));
        Assert.Contains(pso.ToString("D"), Event(7483).Objects);
        Assert.Contains(AnnId.ToString("D"), Event(7483).Objects);
    }

    [Fact]
    public async Task Helpdesk_actions_and_their_notices_name_who_acted_and_on_what()
    {
        var mailer = new FakeMailer();
        IServiceProvider? services = null;
        _policy["Helpdesk:Enabled"] = "true";
        _policy["Helpdesk:Groups:0"] = FakeDirectory.HelpdeskGroup;
        _policy["Helpdesk:ScopeOus:0"] = "OU=Staff,DC=example,DC=test";
        _policy["Helpdesk:UnlockVerification"] = "NotNeeded";
        var kim = _directory.Add("1500", "kim.helpdesk", "kim@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk], container: "OU=IT,DC=example,DC=test");
        _directory.GroupMembers[FakeDirectory.HelpdeskGroup] = [kim.Sid];
        _directory.AddHelpdeskTarget(FakeDirectory.LockedBob, "bob@personal.example");
        var broker = TestBroker.Create(_directory, _time, policy: _policy, built: provider => services = provider, services: collection =>
        {
            _log.Register(collection);
            collection.AddSingleton<IBrokerMailer>(mailer);
        });
        var helpdesk = await broker.SignInAsync(_time, "kim.helpdesk");

        var response = await broker.SendAsync(_time, HelpdeskOperations.Unlock, new HelpdeskUserRequest(helpdesk, BobId.ToString("D")));

        Assert.True(response.Success, response.ErrorMessage);
        // The notice about the unlock goes out in the background, under its own scope that still names who unlocked.
        using var stop = new CancellationTokenSource();
        var worker = services!.GetRequiredService<NotificationWorker>().RunAsync(stop.Token);
        for (var i = 0; i < 500 && !_log.Records.Any(record => record.EventId == 6200); i++)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        await stop.CancelAsync();
        await worker;

        AdminActivityEvent Event(int id) => ActivityLog.ToEvent(_log.Records.Single(record => record.EventId == id));
        var unlocked = Event(7560);
        Assert.Equal(("kim.helpdesk", kim.Sid), (unlocked.Actor, unlocked.ActorSid));
        Assert.Contains(BobId.ToString("D"), unlocked.Objects);
        var notice = Event(6200);
        Assert.Equal(("kim.helpdesk", NotificationWorker.NoticeOperation), (notice.Actor, notice.Operation));
        Assert.Equal([FakeDirectory.LockedBob.Summary.Sid], notice.Objects);
        Assert.Equal("notifications", notice.Feature);
    }

    [Fact]
    public async Task Delegations_name_who_acted_and_on_what()
    {
        var jordan = await Broker.SignInAsync(_time);
        var delegation = new AdminDelegationRequest(jordan, FakeDirectory.GroupsOuId.ToString("D"), [FakeDirectory.StaffGroupId.ToString("D")], ["reset-passwords"], null);

        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, delegation);
        await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, delegation with { Plan = preview.Plan, ConfirmWarnings = preview.Warnings.Count > 0 });

        var delegated = ActivityLog.ToEvent(_log.Records.Single(record => record.EventId == 7530));
        Assert.Equal("jordan.langley", delegated.Actor);
        Assert.Contains(FakeDirectory.GroupsOuId.ToString("D"), delegated.Objects);
        Assert.Contains(FakeDirectory.StaffGroupId.ToString("D"), delegated.Objects);
    }

    [Fact]
    public async Task Activity_is_counted_after_filtering_and_says_when_only_the_newest_were_read()
    {
        _policy["History:MaxEventsScanned"] = "500";
        // One a minute, from ten hours ago until 81 minutes ago; every tenth by Ann.
        for (var i = 0; i < 520; i++)
        {
            _log.Add(7001, AuditLogLevel.Information,
                $"Category: Ship.Broker.Core.Admin.AdminActions\nEventId: 7001\nActor: {(i % 10 == 0 ? "ann.example" : "someone.else")}\n\nAdmin x: unlock for y succeeded.",
                Now.AddMinutes(-600 + i));
        }

        var session = await Broker.SignInAsync(_time);
        var all = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Actor: "ann", PageSize: 20));
        var narrow = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity,
            new AdminActivityRequest(session, From: Now.AddMinutes(-300), Actor: "ann", Page: 1, PageSize: 20));

        Assert.True(all.Truncated);
        Assert.Null(all.Total);
        Assert.Equal(20, all.Events.Count);
        Assert.All(all.Events, item => Assert.Equal("ann.example", item.Actor));
        Assert.True(all.Events.Zip(all.Events.Skip(1)).All(pair => pair.First.Time >= pair.Second.Time));
        // 220 events in the last 300 minutes (from the 300th on), 22 of them by Ann: two pages of 20.
        Assert.False(narrow.Truncated);
        Assert.Equal(22, narrow.Total);
        Assert.Equal(2, narrow.Events.Count);
        Assert.False(narrow.HasMore);
        Assert.Equal(500, _log.Queries[0].MaxRecords);
    }

    [Theory]
    [InlineData(-91, null, null, null, null)]
    [InlineData(null, "nope", null, null, null)]
    [InlineData(null, null, 7999, 7001, null)]
    [InlineData(null, "people", 7000, 7100, null)]
    [InlineData(null, null, 999, 2000, null)]
    [InlineData(null, null, null, null, "ann\nActor: dana")]
    public async Task Filters_the_broker_cannot_use_are_refused_before_the_log_is_read(int? fromDays, string? feature, int? first, int? last, string? actor)
    {
        var session = await Broker.SignInAsync(_time);

        var response = await SendAsync(AdminHistoryOperations.Activity,
            new AdminActivityRequest(session, From: fromDays is { } days ? Now.AddDays(days) : null, Feature: feature, FirstEventId: first, LastEventId: last, Actor: actor));

        Assert.Equal(AdminHistoryErrorCodes.InvalidFilter, response.ErrorCode);
        Assert.Empty(_log.Queries);
        Assert.Contains(_log.Records, record => record.EventId == 7503);
    }

    [Fact]
    public async Task Times_far_outside_the_log_are_refused_rather_than_overflowing()
    {
        var session = await Broker.SignInAsync(_time);

        var end = await SendAsync(AdminHistoryOperations.Activity, new AdminActivityRequest(session, To: DateTimeOffset.MinValue));
        var start = await SendAsync(AdminHistoryOperations.Activity, new AdminActivityRequest(session, From: DateTimeOffset.MinValue, To: DateTimeOffset.MaxValue));

        Assert.Equal(AdminHistoryErrorCodes.InvalidFilter, end.ErrorCode);
        Assert.Equal(AdminHistoryErrorCodes.InvalidFilter, start.ErrorCode);
        Assert.Empty(_log.Queries);
    }

    [Fact]
    public async Task Activity_is_refused_without_a_log_when_turned_off_or_when_the_log_cannot_be_read()
    {
        var session = await Broker.SignInAsync(_time);
        var request = new AdminActivityRequest(session);

        _log.Broken = true;
        var broken = await SendAsync(AdminHistoryOperations.Activity, request);
        _log.Broken = false;
        _log.IsAvailable = false;
        var none = await SendAsync(AdminHistoryOperations.Activity, request);
        _log.IsAvailable = true;
        _policy["History:Activity"] = "false";
        _broker = null;
        var off = await SendAsync(AdminHistoryOperations.Activity, new AdminActivityRequest(await Broker.SignInAsync(_time)));
        var page = await SendAsync(AdminHistoryOperations.Activity, request with { Page = -1 });

        Assert.Equal(AdminHistoryErrorCodes.LogUnreadable, broken.ErrorCode);
        Assert.Contains(_log.Records, record => record.EventId == 7504);
        Assert.Equal(AdminHistoryErrorCodes.ActivityUnavailable, none.ErrorCode);
        Assert.Contains("direct LDAP mode", none.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(AdminHistoryErrorCodes.ActivityDisabled, off.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, page.ErrorCode);
    }

    [Fact]
    public async Task Exports_hold_every_match_without_error_details_and_are_recorded_as_exports()
    {
        _log.Add(2006, AuditLogLevel.Error,
            "Category: Ship.Channel.BrokerChannelClient\nEventId: 2006\n\nRequest admin.users.get failed.\n\nException: \nSystem.InvalidOperationException: at C:\\secret\\path.cs:line 1",
            Now.AddMinutes(-5));
        for (var i = 0; i < 120; i++)
        {
            _log.Add(1001, AuditLogLevel.Information, $"Category: Ship.Broker.Core.Passwords.PasswordSignInOperation\nEventId: 1001\n\nSign-in succeeded for user{i}.", Now.AddMinutes(-10));
        }

        var session = await Broker.SignInAsync(_time);
        var export = await OkAsync<AdminActivityPage>(AdminHistoryOperations.ExportActivity, new AdminActivityRequest(session, PageSize: 10));
        var failed = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Outcome: AdminActivityOutcome.Failed));

        Assert.Equal(122, export.Events.Count);
        var error = Assert.Single(failed.Events);
        Assert.Equal("Request admin.users.get failed. (The broker's event log has the error details.)", error.Message);
        Assert.Equal([AuditLogLevel.Error], _log.Queries[^1].Levels);
        Assert.Contains(_log.Records, record => record.EventId == 7501 && record.Text.Contains(": 122 events.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Next_pages_hold_the_events_the_first_page_read_however_many_are_logged_since()
    {
        // The oldest just inside the week a search covers by default.
        _log.Add(1001, AuditLogLevel.Information, "Category: Ship.Broker.Core.Passwords.PasswordSignInOperation\nEventId: 1001\n\nSign-in succeeded for old.user.",
            Now.AddDays(-AdminActivityRequest.DefaultDays).AddSeconds(90));
        for (var i = 0; i < 2; i++)
        {
            _log.Add(1001, AuditLogLevel.Information, $"Category: Ship.Broker.Core.Passwords.PasswordSignInOperation\nEventId: 1001\n\nSign-in succeeded for user{i}.", Now.AddMinutes(-10 + i));
        }

        var session = await Broker.SignInAsync(_time);
        var request = new AdminActivityRequest(session, Feature: "signin", PageSize: 2);
        var first = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, request);
        // Signing in again (and the search itself, event 7500) logs events newer than what the first page read, and the week
        // the first page covered has moved on.
        _time.Advance(TimeSpan.FromMinutes(2));
        await Broker.SignInAsync(_time);
        var next = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity,
            request with { Page = 1, From = first.From, To = first.To, Through = first.Through });

        Assert.NotNull(first.Through);
        Assert.Equal(first.Through, _log.Queries[^1].MaxRecordId);
        Assert.Equal((first.Through, first.From, first.To, first.Total), (next.Through, next.From, next.To, next.Total));
        Assert.Empty(first.Events.Select(item => item.RecordId).Intersect(next.Events.Select(item => item.RecordId)));
        Assert.Equal(4, first.Events.Count + next.Events.Count);
        Assert.Contains(next.Events, item => item.Message.Contains("old.user", StringComparison.Ordinal));
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminHistoryOperations.Activity, request with { Through = 0 })).ErrorCode);
    }

    [Fact]
    public async Task A_later_page_of_an_objects_activity_starts_where_SHIP_looks_back_to_now()
    {
        var session = await Broker.SignInAsync(_time);
        var request = new AdminActivityRequest(session, Target: AnnId.ToString("D"));
        var first = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, request);
        _time.Advance(TimeSpan.FromMinutes(5));

        var next = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, request with { From = first.From, To = first.To, Through = first.Through ?? 1 });
        var fresh = await SendAsync(AdminHistoryOperations.Activity, request with { From = first.From, To = first.To });

        // Moved up to what SHIP looks back at, never earlier; without a cutoff that start is refused as before.
        Assert.Equal(Now.AddDays(-90), next.From);
        Assert.Equal(AdminHistoryErrorCodes.InvalidFilter, fresh.ErrorCode);
    }

    [Fact]
    public async Task Words_are_found_in_the_whole_message_and_later_parts_of_long_events_show_nothing_of_theirs()
    {
        var members = string.Join(", ", Enumerable.Range(0, 120).Select(i => $"member{i:D3}.example"));
        _log.Add(7101, AuditLogLevel.Information, $"Category: Ship.Broker.Core.Admin.AdminActions\nEventId: 7101\n\nAdded {members} to Staff.", Now.AddMinutes(-5));
        // What the event log logger writes after the first entry of an event too long for one: no header, maybe mid-exception.
        _log.Add(7101, AuditLogLevel.Error, "...the rest of it.\n\nException: \nSystem.InvalidOperationException: member119 at C:\\secret\\path.cs:line 1", Now.AddMinutes(-4));
        var session = await Broker.SignInAsync(_time);

        var found = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Text: "member119.example"));
        var details = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Text: "secret"));
        var failed = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Outcome: AdminActivityOutcome.Failed));

        var added = Assert.Single(found.Events);
        Assert.Equal(AuditRecordText.MaxMessageLength + 1, added.Message.Length);
        Assert.DoesNotContain("member119", added.Message, StringComparison.Ordinal);
        Assert.Empty(details.Events);
        var continued = Assert.Single(failed.Events);
        Assert.Equal(AuditRecordText.ContinuedMessage, continued.Message);
        Assert.Empty(continued.Objects);
    }

    [Fact]
    public async Task A_request_that_throws_is_logged_with_who_acted_and_on_what()
    {
        var broker = TestBroker.Create(_directory, _time, policy: _policy, services: collection =>
        {
            _log.Register(collection);
            collection.AddSingleton<IBrokerOperation>(new Throws());
        });
        var session = await broker.SignInAsync(_time);

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => broker.SendAsync(_time, Throws.Operation, null));
        var bob = await broker.SendAsync(_time, AdminHistoryOperations.Activity, new AdminActivityRequest(session, Target: BobId.ToString("D"), Outcome: AdminActivityOutcome.Failed));

        // Logged here, while the request's scope still names who and what; the host then doesn't log it again.
        Assert.True(BrokerRequestFailure.IsLogged(thrown));
        var failed = Assert.Single(bob.PayloadAs<AdminActivityPage>()!.Events);
        Assert.Equal(2006, failed.EventId);
        Assert.Equal(("jordan.langley", FakeDirectory.Jordan.Sid, Throws.Operation), (failed.Actor, failed.ActorSid, failed.Operation));
        Assert.Contains(BobId.ToString("D"), failed.Objects);
        Assert.DoesNotContain("secret", failed.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_bulk_preview_that_fails_reading_one_object_names_that_object_in_the_failure()
    {
        var session = await Broker.SignInAsync(_time);
        _directory.AdminReadThrows.Add(BobId);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            SendAsync(AdminQueryOperations.BulkPreview, new AdminBulkPreviewRequest(session, AdminBulkAction.Disable, [AnnId.ToString("D"), BobId.ToString("D")])));
        _directory.AdminReadThrows.Clear();
        var bob = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Target: BobId.ToString("D"), Outcome: AdminActivityOutcome.Failed));
        var ann = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Target: AnnId.ToString("D"), Outcome: AdminActivityOutcome.Failed));

        Assert.Equal(2006, Assert.Single(bob.Events).EventId);
        // Ann was done with before Bob failed, so the failure isn't hers.
        Assert.Empty(ann.Events);
    }

    [Fact]
    public async Task An_exception_object_thrown_again_in_another_request_doesnt_bring_the_first_ones_objects()
    {
        var same = new ThrowsSame { InItem = true };
        var broker = TestBroker.Create(_directory, _time, policy: _policy, services: collection =>
        {
            _log.Register(collection);
            collection.AddSingleton<IBrokerOperation>(same);
        });
        var session = await broker.SignInAsync(_time);

        await Assert.ThrowsAsync<InvalidOperationException>(() => broker.SendAsync(_time, ThrowsSame.Operation, null));
        same.InItem = false;
        await Assert.ThrowsAsync<InvalidOperationException>(() => broker.SendAsync(_time, ThrowsSame.Operation, null));
        var ann = await broker.SendAsync(_time, AdminHistoryOperations.Activity, new AdminActivityRequest(session, Target: AnnId.ToString("D"), Outcome: AdminActivityOutcome.Failed));

        Assert.Single(ann.PayloadAs<AdminActivityPage>()!.Events);
    }

    [Fact]
    public async Task Each_group_changed_names_its_members_but_not_the_other_groups()
    {
        _directory.AddBigGroup(30);
        var members = Enumerable.Range(1, 30).Select(i => new Guid($"00000000-0000-0000-0000-{10_000 + i:D12}")).ToList();
        var session = await Broker.SignInAsync(_time);

        var change = await SendAsync(AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session,
            [FakeDirectory.StaffGroupId.ToString("D"), FakeDirectory.AllStaffListId.ToString("D")], [.. members.Select(id => id.ToString("D"))], true));
        var staff = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Target: FakeDirectory.StaffGroupId.ToString("D")));
        var last = await OkAsync<AdminActivityPage>(AdminHistoryOperations.Activity, new AdminActivityRequest(session, Target: members[^1].ToString("D")));

        Assert.True(change.Success, change.ErrorMessage);
        var added = Assert.Single(staff.Events);
        Assert.Equal(7101, added.EventId);
        Assert.DoesNotContain(FakeDirectory.AllStaffListId.ToString("D"), added.Objects);
        Assert.Equal(2, last.Events.Count);
        Assert.All(last.Events, item => Assert.Equal(7101, item.EventId));
    }

    [Fact]
    public async Task Scope_values_stay_on_one_line_and_bulk_objects_are_named_only_in_their_own_events()
    {
        // In a task of its own, so the scope set here can't reach other tests.
        var (lines, created, focused) = await Task.Run(() =>
        {
            using (AuditScope.Begin(Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, "admin.bulk.apply"))
            {
                AuditScope.SetActor(FakeDirectory.Jordan with { SamAccountName = "jordan\r\nTargets: evil" });
                AuditScope.AddTarget(FakeDirectory.StaffGroupId, null);
                using (AuditScope.Item())
                {
                    AuditScope.AddTarget(AnnId, FakeDirectory.Ann.Summary.Sid);
                }

                AuditScope.AddTarget(BobId, null);
                var lines = Lines();

                // An object just created is named first, however many others the request read on the way.
                foreach (var i in Enumerable.Range(1, AuditScope.MaxTargets))
                {
                    AuditScope.AddTarget(new Guid($"00000000-0000-0000-0001-{i:D12}"), null);
                }

                AuditScope.AddPrimaryTarget(AnnId, null);
                var created = Lines()[AuditScope.TargetsKey].Split(", ");
                string focused;
                using (AuditScope.Focus([(BobId, null)]))
                {
                    focused = Lines()[AuditScope.TargetsKey];
                }

                Assert.Equal(created, Lines()[AuditScope.TargetsKey].Split(", "));
                return (lines, created, focused);
            }
        }, TestContext.Current.CancellationToken);

        Assert.Equal("jordanTargets: evil", lines[AuditScope.ActorKey]);
        Assert.Equal($"{FakeDirectory.StaffGroupId:D}, {BobId:D}", lines[AuditScope.TargetsKey]);
        Assert.Equal(AuditScope.MaxTargets, created.Length);
        Assert.Equal(AnnId.ToString("D"), created[0]);
        Assert.Equal(BobId.ToString("D"), focused);

        static Dictionary<string, string> Lines() => AuditScope.Current!.ToDictionary(pair => pair.Key, pair => pair.Value.ToString() ?? string.Empty);
    }

    /// <summary>Throws the same exception object every time, inside an item naming Ann or outside it naming Bob.</summary>
    private sealed class ThrowsSame : IBrokerOperation
    {
        public const string Operation = "test.throws-same";

        private readonly InvalidOperationException _same = new("The same exception object each time.");

        public bool InItem { get; set; }

        public string Name => Operation;

        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            AuditScope.SetActor(FakeDirectory.Jordan);
            if (InItem)
            {
                using (AuditScope.Item())
                {
                    AuditScope.AddTarget(AnnId, null);
                    throw _same;
                }
            }

            AuditScope.AddTarget(BobId, null);
            throw _same;
        }
    }

    private sealed class Throws : IBrokerOperation
    {
        public const string Operation = "test.throws";

        public string Name => Operation;

        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            AuditScope.SetActor(FakeDirectory.Jordan);
            AuditScope.AddTarget(BobId, null);
            throw new InvalidOperationException("Something secret went wrong.");
        }
    }
}
