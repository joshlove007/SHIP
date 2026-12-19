using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Hygiene;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class HygieneTests
{
    private const string Staff = "OU=Staff," + FakeDirectory.DomainDn;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeMailer _mailer = new();
    private readonly InMemoryCleanupStore _store = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Notifications:PortalAddress"] = "https://ship.example.test",
        ["Notifications:SendTo"] = "RecoveryEmailOrMail",
    };

    private IServiceProvider? _services;
    private IBrokerRequestHandler? _broker;

    public HygieneTests()
    {
        // One domain controller (the broker's own), so the search's lastLogon is every DC's; everyone already there is in use.
        _directory.DomainControllers.Remove(FakeDirectory.OtherDc);
        _directory.MarkAllSignedIn(_time.GetUtcNow().AddDays(-1));
    }

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
        services: services =>
        {
            services.AddSingleton<IBrokerMailer>(_mailer);
            services.AddSingleton<ICleanupStore>(_store);
        },
        built: provider => _services = provider);

    private DateTimeOffset Now => _time.GetUtcNow();

    private CleanupRuns Runs
    {
        get
        {
            _ = Broker;
            return _services!.GetRequiredService<CleanupRuns>();
        }
    }

    private Task<SessionRequest> SignInAsync(string username = "josh.lovelace") => Broker.SignInAsync(_time, username);

    private async Task<AdminStaleResult> StaleAsync(SessionRequest session, int? inactive = null, int? never = null, bool includeDisabled = false)
    {
        var response = await Broker.SendAsync(_time, AdminHygieneOperations.Stale, new AdminStaleRequest(session, inactive, never, IncludeDisabled: includeDisabled));
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<AdminStaleResult>()!;
    }

    private static List<string> Names(AdminStaleResult result) => [.. result.Accounts.Select(account => account.Item.Name)];

    private static AdminEntry Entry(string dn, params (string Name, string Value)[] values) =>
        new(dn, values.Select(value => new KeyValuePair<string, AdminEntryValues>(value.Name, new AdminEntryValues([System.Text.Encoding.UTF8.GetBytes(value.Value)])))
            .Append(new("objectGUID", new AdminEntryValues([Guid.NewGuid().ToByteArray()]))));

    private static string FileTime(DateTimeOffset time) => time.UtcDateTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture);

    private static string Generalized(DateTimeOffset time) => time.UtcDateTime.ToString("yyyyMMddHHmmss'.0Z'", CultureInfo.InvariantCulture);

    private StaleRules Rules(bool includeDisabled = false, IReadOnlyList<string>? excludedOus = null, IReadOnlyList<ExcludedGroup>? groups = null) =>
        new(Now, 90, 30, true, includeDisabled, true, true, excludedOus ?? [], groups ?? []);

    private static AdminEntry User(string name, string rid, DateTimeOffset? created, DateTimeOffset? lastLogon, int flags = 0x200, string container = Staff,
        params (string Name, string Value)[] more)
    {
        var values = new List<(string, string)>
        {
            ("objectClass", "user"), ("sAMAccountName", name), ("userAccountControl", flags.ToString(CultureInfo.InvariantCulture)), ("primaryGroupID", "513"),
        };
        if (created is { } made)
        {
            values.Add(("whenCreated", Generalized(made)));
        }

        if (lastLogon is { } signedIn)
        {
            values.Add(("lastLogonTimestamp", FileTime(signedIn)));
        }

        values.AddRange(more);
        var entry = Entry($"CN={name},{container}", [.. values]);
        return new AdminEntry(entry.DistinguishedName, entry.Attributes.Append(new("objectSid", new AdminEntryValues([FakeDirectory.SidBytes(FakeDirectory.DomainSid + rid)]))));
    }

    [Fact]
    public void The_rules_find_long_unused_accounts_and_never_used_ones_only_after_their_grace_period()
    {
        var rules = Rules();

        Assert.Equal(StaleVerdict.Stale, rules.Classify(User("old", "-5001", Now.AddDays(-400), Now.AddDays(-91))).Verdict);
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("recent", "-5002", Now.AddDays(-400), Now.AddDays(-89))).Verdict);
        var never = rules.Classify(User("never", "-5003", Now.AddDays(-31), null));
        Assert.Equal([AdminStaleReason.NeverSignedIn], never.Candidate!.Reasons);
        // A new account isn't caught before its first sign-in, and one whose age can't be read never is.
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("new", "-5004", Now.AddDays(-29), null)).Verdict);
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("unknown-age", "-5005", null, null)).Verdict);
        // Asked every DC: a sign-in the replicated time doesn't know yet keeps it.
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("old", "-5001", Now.AddDays(-400), Now.AddDays(-91)), Now.AddDays(-2), exactKnown: true).Verdict);
        var expired = rules.Classify(User("expired", "-5006", Now.AddDays(-400), Now.AddDays(-5), more: ("accountExpires", FileTime(Now.AddDays(-1)))));
        Assert.Equal([AdminStaleReason.Expired], expired.Candidate!.Reasons);
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("never-expires", "-5007", Now.AddDays(-400), Now.AddDays(-5), more: ("accountExpires", "9223372036854775807"))).Verdict);
    }

    [Fact]
    public void Disabled_unreadable_built_in_and_domain_controller_accounts_are_never_stale_and_exclusions_count_apart()
    {
        var rules = Rules();
        var old = Now.AddDays(-400);

        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("disabled", "-5010", old, old, flags: 0x202)).Verdict);
        Assert.Equal(StaleVerdict.Stale, Rules(includeDisabled: true).Classify(User("disabled", "-5010", old, old, flags: 0x202)).Verdict);
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(Entry($"CN=flags,{Staff}", ("objectClass", "user"), ("sAMAccountName", "flags"), ("whenCreated", Generalized(old)))).Verdict);
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("Administrator", "-500", old, old)).Verdict);
        Assert.Equal(StaleVerdict.NotStale, rules.Classify(User("DC02$", "-5011", old, old, flags: 0x82000)).Verdict);

        var excludedOu = Rules(excludedOus: ["OU=Break glass," + FakeDirectory.DomainDn]);
        Assert.Equal(StaleVerdict.Excluded, excludedOu.Classify(User("glass", "-5012", old, old, container: "OU=Break glass," + FakeDirectory.DomainDn)).Verdict);
        // The primary group counts, which Active Directory leaves out of memberOf.
        var byPrimaryGroup = Rules(groups: [new ExcludedGroup("CN=Service Accounts,OU=Groups," + FakeDirectory.DomainDn, FakeDirectory.DomainSid + "-513")]);
        Assert.Equal(StaleVerdict.Excluded, byPrimaryGroup.Classify(User("service", "-5013", old, old)).Verdict);
        Assert.Contains("(!(primaryGroupID=513))", byPrimaryGroup.Filter(), StringComparison.Ordinal);
        Assert.Contains("1.2.840.113556.1.4.1941", byPrimaryGroup.Filter(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_page_lists_what_the_admin_can_see_by_the_rules_and_leaves_out_excluded_groups_and_later_sign_ins()
    {
        _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        _directory.AddStale(2, "Never Used", "never.used", Now.AddDays(-60));
        _directory.AddStale(3, "Brand New", "brand.new", Now.AddDays(-3));
        _directory.AddStale(4, "Busy Elsewhere", "busy.elsewhere", Now.AddDays(-400), Now.AddDays(-200), lastLogon: Now.AddDays(-1));
        var service = _directory.AddStale(5, "Old Service", "svc.old", Now.AddDays(-400), Now.AddDays(-300));
        _directory.AddStale(6, "OLD-PC", "old-pc", Now.AddDays(-400), Now.AddDays(-150), container: "OU=Computers," + FakeDirectory.DomainDn, computer: true);
        _directory.AddStale(7, "Expired Vendor", "expired.vendor", Now.AddDays(-400), Now.AddDays(-20)).Values["accountExpires"] = [FileTime(Now.AddDays(-3))];
        var services = _directory.AddGroup(7001, "Service Accounts", service.DistinguishedName);
        var nested = _directory.AddGroup(7002, "Excluded Parent", _directory.Object(services).DistinguishedName);
        // Named by DN, as Settings allows.
        _policy["Cleanup:ExcludeGroups:0"] = _directory.Object(nested).DistinguishedName;
        var session = await SignInAsync();

        var result = await StaleAsync(session);

        Assert.Equal(["Never Used", "Long Gone", "OLD-PC", "Expired Vendor"], Names(result));
        Assert.Equal(1, result.SignedInSince);
        Assert.Equal(AdminSignInSource.AllDomainControllers, result.Accounts[1].Source);
        Assert.Null(result.ExactNote);
        Assert.Equal(["Never Used", "Expired Vendor"], Names(await StaleAsync(session, inactive: 3650)));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7640);
    }

    [Fact]
    public async Task Nothing_is_listed_for_someone_outside_the_admin_group_or_when_an_excluded_group_is_missing()
    {
        _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var outsider = await SignInAsync();
        Assert.Equal(AdminErrorCodes.NotAdmin, (await Broker.SendAsync(_time, AdminHygieneOperations.Stale, new AdminStaleRequest(outsider))).ErrorCode);
        Assert.Empty(_directory.QuerySearches);

        _directory.GroupMembers[FakeDirectory.AdminGroup].Add(FakeDirectory.Josh.Sid);
        _policy["Cleanup:ExcludeGroups:0"] = "No Such Group";
        _broker = null;
        var admin = await SignInAsync();
        Assert.Equal(AdminHygieneErrorCodes.ExclusionUnknown, (await Broker.SendAsync(_time, AdminHygieneOperations.Stale, new AdminStaleRequest(admin))).ErrorCode);
    }

    [Fact]
    public async Task With_several_domain_controllers_one_that_saw_a_recent_sign_in_drops_the_account_and_one_that_doesnt_answer_keeps_it_approximate()
    {
        _directory.DomainControllers.Add(FakeDirectory.OtherDc);
        foreach (var id in new[] { FakeDirectory.Ann.Summary.Id, FakeDirectory.LockedBob.Summary.Id })
        {
            _directory.Object(id).Values["whenCreated"] = [Generalized(Now.AddDays(-500))];
            _directory.Object(id).Values["lastLogonTimestamp"] = [FileTime(Now.AddDays(-200))];
        }

        _directory.SetSignIn(FakeDirectory.OtherDc, FakeDirectory.Ann.Summary.Id, lastLogon: Now.AddDays(-2));
        _directory.SetSignIn(FakeDirectory.OtherDc, FakeDirectory.LockedBob.Summary.Id, lastLogon: Now.AddDays(-150));
        var session = await SignInAsync();

        var result = await StaleAsync(session);

        var bob = Assert.Single(result.Accounts);
        Assert.Equal(FakeDirectory.LockedBob.Summary.Id, bob.Item.Id);
        Assert.Equal(AdminSignInSource.AllDomainControllers, bob.Source);
        Assert.Equal(Now.AddDays(-150), bob.LastSignIn!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal(1, result.SignedInSince);

        _directory.FailingDcs.Add(FakeDirectory.OtherDc.Name);
        result = await StaleAsync(session);
        Assert.Equal(2, result.Accounts.Count);
        Assert.All(result.Accounts, account => Assert.Equal(AdminSignInSource.Approximate, account.Source));
        Assert.NotNull(result.ExactNote);
    }

    [Fact]
    public async Task Adding_a_note_keeps_the_description_and_skips_what_already_has_it()
    {
        var gone = _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        var noted = _directory.AddStale(2, "Noted", "noted", Now.AddDays(-400), Now.AddDays(-200));
        noted.Values["description"] = ["Contractor. Stale 2026-12"];
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.AddNote, [gone.Id, noted.Id], value: "Stale 2026-12");

        Assert.Equal(AdminBulkItemState.Change, plan.Items.Single(item => item.Id == gone.Id).State);
        Assert.Equal(AdminBulkItemState.NoChange, plan.Items.Single(item => item.Id == noted.Id).State);
        var applied = await Broker.SendAsync(_time, AdminQueryOperations.BulkApply, new AdminBulkApplyRequest(session, plan.PlanId!.Value, [gone.Id]));
        Assert.True(applied.Success, applied.ErrorMessage);
        Assert.Equal(["Test account Stale 2026-12"], gone.Values["description"]);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await PreviewAsync(session, AdminBulkAction.AddNote, [gone.Id], value: "  ")).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await PreviewAsync(session, AdminBulkAction.AddNote, [gone.Id])).ErrorCode);
    }

    [Fact]
    public async Task Deleting_in_bulk_needs_the_recycle_bin_and_never_takes_the_admin_protected_or_non_empty_objects()
    {
        var gone = _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        var holder = _directory.AddStale(2, "Holder", "holder", Now.AddDays(-400), Now.AddDays(-200));
        _directory.AddChildObject("CN=Device,CN=Holder," + Staff, "msDS-Device");
        _policy["Admin:AllowProtectedAccounts"] = "false";
        var session = await SignInAsync();

        _directory.RecycleBinEnabled = false;
        Assert.Equal(AdminQueryErrorCodes.ActionUnavailable, (await PreviewAsync(session, AdminBulkAction.Delete, [gone.Id])).ErrorCode);

        _directory.RecycleBinEnabled = true;
        var plan = await PlanAsync(session, AdminBulkAction.Delete, [gone.Id, holder.Id, FakeDirectory.JoshAsTarget.Summary.Id, FakeDirectory.ProtectedDana.Summary.Id, FakeDirectory.StaffGroupId]);

        Assert.Equal(AdminBulkItemState.Change, plan.Items.Single(item => item.Id == gone.Id).State);
        Assert.Equal(AdminBulkItemState.Skip, plan.Items.Single(item => item.Id == holder.Id).State);
        Assert.Equal(AdminBulkItemState.Skip, plan.Items.Single(item => item.Id == FakeDirectory.JoshAsTarget.Summary.Id).State);
        Assert.Equal(AdminBulkItemState.Skip, plan.Items.Single(item => item.Id == FakeDirectory.ProtectedDana.Summary.Id).State);
        Assert.Equal(AdminBulkItemState.Skip, plan.Items.Single(item => item.Id == FakeDirectory.StaffGroupId).State);
        var applied = await Broker.SendAsync(_time, AdminQueryOperations.BulkApply, new AdminBulkApplyRequest(session, plan.PlanId!.Value, [gone.Id]));
        Assert.True(applied.Success, applied.ErrorMessage);
        Assert.Equal(AdminBulkOutcomeState.Done, applied.PayloadAs<AdminBulkApplyResult>()!.Items.Single().State);
        Assert.Contains(_directory.LifecycleCalls, call => call.Contains(gone.Id.ToString("D"), StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_scheduled_run_only_reports_by_default_and_can_never_be_told_to_delete()
    {
        var policy = new CleanupPolicy();

        Assert.False(policy.ScheduleEnabled);
        Assert.Equal(AdminCleanupMode.ReportOnly, policy.ScheduledAction);
        Assert.DoesNotContain(Enum.GetNames<AdminCleanupMode>(), name => name.Contains("Delete", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_policy_asking_scheduled_runs_to_delete_is_refused_and_nothing_runs()
    {
        _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        _policy["Cleanup:ScheduleEnabled"] = "true";
        _policy["Cleanup:ScheduledAction"] = "Delete";
        _policy["Cleanup:Ous:0"] = Staff;

        Assert.Null(await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken));
        Assert.Empty(_directory.CleanupCalls);
        Assert.Empty(_directory.LifecycleCalls);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7644);
    }

    [Fact]
    public async Task A_report_only_run_changes_nothing_writes_a_report_and_emails_a_link_to_it()
    {
        _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        _directory.AddStale(2, "Never Used", "never.used", Now.AddDays(-60));
        _policy["Cleanup:ScheduleEnabled"] = "true";
        _policy["Cleanup:ReportTo:0"] = "it@example.test";

        var report = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);

        Assert.NotNull(report);
        Assert.Equal(AdminCleanupMode.ReportOnly, report.Summary.Mode);
        Assert.Equal(2, report.Summary.Found);
        Assert.All(report.Entries, entry => Assert.Equal(AdminCleanupOutcome.Listed, entry.Outcome));
        Assert.Empty(_directory.CleanupCalls);
        Assert.Empty(_directory.LifecycleCalls);
        var mail = Assert.Single(_mailer.Sent);
        Assert.Equal("it@example.test", mail.To);
        Assert.Contains($"https://ship.example.test/admin/stale/runs/{report.Summary.Id:D}", mail.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("long.gone", mail.TextBody, StringComparison.OrdinalIgnoreCase);
        Assert.Single(Runs.Reports());
    }

    [Fact]
    public void A_scheduled_run_that_changes_accounts_needs_the_OUs_spelled_out_and_a_long_enough_rule()
    {
        var policy = new CleanupPolicy { ScheduleEnabled = true, ScheduledAction = AdminCleanupMode.Disable, InactiveDays = 20 };

        var errors = policy.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(policy)).ToList();

        Assert.Contains(errors, error => error.MemberNames.Contains(nameof(CleanupPolicy.Ous)));
        Assert.Contains(errors, error => error.MemberNames.Contains(nameof(CleanupPolicy.InactiveDays)));
        policy.ScheduledAction = AdminCleanupMode.Move;
        Assert.Contains(policy.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(policy)), error => error.MemberNames.Contains(nameof(CleanupPolicy.MoveTo)));
    }

    [Fact]
    public async Task A_disabling_run_warns_people_first_then_disables_only_stale_unprotected_non_admin_accounts_in_its_OUs()
    {
        var warned = _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        warned.Values["otherMailbox"] = ["long.gone@personal.example"];
        var silent = _directory.AddStale(2, "No Address", "no.address", Now.AddDays(-400), Now.AddDays(-200));
        var computer = _directory.AddStale(3, "OLD-PC", "old-pc", Now.AddDays(-400), Now.AddDays(-150), container: "OU=Computers," + FakeDirectory.DomainDn, computer: true);
        var outside = _directory.AddStale(4, "Elsewhere", "elsewhere", Now.AddDays(-400), Now.AddDays(-200), container: "OU=Groups," + FakeDirectory.DomainDn);
        var protectedOne = _directory.AddStale(5, "Old Admin", "old.admin", Now.AddDays(-400), Now.AddDays(-200));
        protectedOne.Values["adminCount"] = ["1"];
        var adminMember = _directory.AddStale(6, "Old Console Admin", "old.console", Now.AddDays(-400), Now.AddDays(-200));
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(adminMember.DistinguishedName);
        _policy["Cleanup:ScheduleEnabled"] = "true";
        _policy["Cleanup:ScheduledAction"] = "Disable";
        _policy["Cleanup:Ous:0"] = Staff;
        _policy["Cleanup:Ous:1"] = "OU=Computers," + FakeDirectory.DomainDn;
        _policy["Cleanup:WarnDays"] = "14";

        var first = await Runs.RunAsync(AdminCleanupTrigger.Schedule, TestContext.Current.CancellationToken);

        Assert.NotNull(first);
        Assert.Equal(AdminCleanupOutcome.Warned, Outcome(first, warned.Id));
        Assert.Equal(AdminCleanupOutcome.Skipped, Outcome(first, silent.Id));
        // Computers aren't warned: nobody to email.
        Assert.Equal(AdminCleanupOutcome.Disabled, Outcome(first, computer.Id));
        Assert.DoesNotContain(first.Entries, entry => entry.Id == outside.Id || entry.Id == adminMember.Id);
        Assert.Equal(AdminCleanupOutcome.Skipped, Outcome(first, protectedOne.Id));
        Assert.Equal([$"disable {computer.Id:D}"], _directory.CleanupCalls);
        var warning = Assert.Single(_mailer.Sent);
        Assert.Equal("long.gone@personal.example", warning.To);
        Assert.Contains(Now.AddDays(14).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), warning.TextBody, StringComparison.Ordinal);

        _time.Advance(TimeSpan.FromDays(7));
        var waiting = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);
        Assert.Equal(AdminCleanupOutcome.WaitingForWarning, Outcome(waiting!, warned.Id));

        _time.Advance(TimeSpan.FromDays(8));
        var acted = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);
        Assert.Equal(AdminCleanupOutcome.Disabled, Outcome(acted!, warned.Id));
        Assert.Equal("514", warned.Text("userAccountControl"));
        Assert.Equal("512", protectedOne.Text("userAccountControl"));
        Assert.Equal("512", adminMember.Text("userAccountControl"));
        Assert.Equal("512", outside.Text("userAccountControl"));
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task A_person_who_signs_in_after_the_warning_is_left_alone_and_a_change_meanwhile_is_never_undone()
    {
        var user = _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        user.Values["mail"] = ["long.gone@example.test"];
        var other = _directory.AddStale(2, "OLD-PC", "old-pc", Now.AddDays(-400), Now.AddDays(-150), computer: true);
        _policy["Cleanup:ScheduleEnabled"] = "true";
        _policy["Cleanup:ScheduledAction"] = "Disable";
        _policy["Cleanup:Ous:0"] = Staff;

        // The computer changed between the search and the change: the exact swap refuses, and nothing is written.
        _directory.BeforeNextCleanupChange = () => other.Values["userAccountControl"] = ["69632"];
        var first = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);
        Assert.Equal(AdminCleanupOutcome.Skipped, Outcome(first!, other.Id));
        Assert.Equal("69632", other.Text("userAccountControl"));
        Assert.Equal(AdminCleanupOutcome.Warned, Outcome(first!, user.Id));

        _time.Advance(TimeSpan.FromDays(15));
        user.Values["lastLogon"] = [FileTime(Now.AddDays(-1))];
        var report = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);

        Assert.DoesNotContain(report!.Entries, entry => entry.Id == user.Id);
        Assert.Equal("512", user.Text("userAccountControl"));
        Assert.DoesNotContain(user.Text("objectSid")!, _store.Read()!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task A_run_stops_at_the_most_changes_and_refuses_to_run_without_its_admin_group_or_readable_state()
    {
        for (var i = 1; i <= 4; i++)
        {
            _directory.AddStale(i, $"PC-{i}", $"pc-{i}", Now.AddDays(-400), Now.AddDays(-100 - i), computer: true);
        }

        _policy["Cleanup:ScheduleEnabled"] = "true";
        _policy["Cleanup:ScheduledAction"] = "Disable";
        _policy["Cleanup:Ous:0"] = Staff;
        _policy["Cleanup:MaxChangesPerRun"] = "2";

        var report = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);
        Assert.Equal(2, report!.Summary.Changed);
        Assert.Equal(2, report.Summary.Left);

        _store.Write("{ not state");
        Assert.Null(await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7652);
    }

    [Fact]
    public async Task The_daily_check_runs_every_few_days_after_the_time_of_day()
    {
        _policy["Cleanup:ScheduleEnabled"] = "true";
        _policy["Cleanup:EveryDays"] = "7";
        _policy["Cleanup:RunTime"] = "00:00";
        Assert.True(Runs.IsDue(Now));
        await Runs.RunAsync(AdminCleanupTrigger.Schedule, TestContext.Current.CancellationToken);

        Assert.False(Runs.IsDue(Now.AddDays(6)));
        Assert.True(Runs.IsDue(Now.AddDays(7)));
    }

    [Fact]
    public async Task A_report_shows_only_the_accounts_the_admin_can_see()
    {
        var shown = _directory.AddStale(1, "Long Gone", "long.gone", Now.AddDays(-400), Now.AddDays(-200));
        var hidden = _directory.AddStale(2, "Hidden Away", "hidden.away", Now.AddDays(-400), Now.AddDays(-200));
        _directory.HiddenFromAdmins.Add(hidden.Id);
        _policy["Cleanup:ScheduleEnabled"] = "true";
        var run = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);
        var session = await SignInAsync();

        var list = (await Broker.SendAsync(_time, AdminHygieneOperations.Runs, session)).PayloadAs<AdminCleanupRunList>()!;
        var response = await Broker.SendAsync(_time, AdminHygieneOperations.Run, new AdminCleanupRunRequest(session, run!.Summary.Id));

        Assert.Equal(run.Summary.Id, Assert.Single(list.Runs).Id);
        var report = response.PayloadAs<AdminCleanupRun>()!;
        Assert.Equal([shown.Id], report.Entries.Select(entry => entry.Id));
        Assert.Equal(1, report.Hidden);
        Assert.NotNull(report.Entries[0].LastSignIn);

        // Sign-in dates the policy hides from admins aren't shown from a report either.
        _policy["Admin:HiddenAttributes:0"] = "lastLogon";
        _broker = null;
        session = await SignInAsync();
        var redacted = (await Broker.SendAsync(_time, AdminHygieneOperations.Run, new AdminCleanupRunRequest(session, run.Summary.Id))).PayloadAs<AdminCleanupRun>()!;
        Assert.Null(Assert.Single(redacted.Entries).LastSignIn);
        Assert.Equal(AdminHygieneErrorCodes.RunNotFound, (await Broker.SendAsync(_time, AdminHygieneOperations.Run, new AdminCleanupRunRequest(session, Guid.NewGuid()))).ErrorCode);
    }

    [Fact]
    public async Task A_run_never_changes_admins_through_a_nested_primary_group_or_who_joined_or_signed_in_while_it_ran()
    {
        // Console Helpers is inside the admin group; Primary Helper is in it only through primaryGroupID, which memberOf leaves out.
        var helpers = _directory.AddGroup(7010, "Console Helpers");
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(_directory.Object(helpers).DistinguishedName);
        var primary = _directory.AddStale(1, "Primary Helper", "primary.helper", Now.AddDays(-900), Now.AddDays(-400));
        primary.Values["primaryGroupID"] = ["7010"];
        var first = _directory.AddStale(2, "OLD-PC", "old-pc", Now.AddDays(-900), Now.AddDays(-300), computer: true);
        var joins = _directory.AddStale(3, "JOIN-PC", "join-pc", Now.AddDays(-900), Now.AddDays(-200), computer: true);
        var returns = _directory.AddStale(4, "BACK-PC", "back-pc", Now.AddDays(-900), Now.AddDays(-150), computer: true);
        // NEW-PC's primary group joins the admin group mid-run.
        var newHelpers = _directory.AddGroup(7030, "New Helpers");
        var promoted = _directory.AddStale(5, "NEW-PC", "new-pc", Now.AddDays(-900), Now.AddDays(-100), computer: true);
        promoted.Values["primaryGroupID"] = ["7030"];
        _policy["Cleanup:ScheduleEnabled"] = "true";
        _policy["Cleanup:ScheduledAction"] = "Disable";
        _policy["Cleanup:Ous:0"] = Staff;
        // While the first one is being disabled, one joins the admin group through Console Helpers and another signs in.
        _directory.BeforeNextCleanupChange = () =>
        {
            _directory.Object(helpers).Values["member"] = [joins.DistinguishedName];
            returns.Values["lastLogon"] = [FileTime(Now)];
            _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(_directory.Object(newHelpers).DistinguishedName);
        };

        var report = await Runs.RunAsync(AdminCleanupTrigger.Settings, TestContext.Current.CancellationToken);

        Assert.DoesNotContain(report!.Entries, entry => entry.Id == primary.Id);
        Assert.Equal(AdminCleanupOutcome.Disabled, Outcome(report, first.Id));
        Assert.Equal(AdminCleanupOutcome.Skipped, Outcome(report, joins.Id));
        Assert.Equal(AdminCleanupOutcome.Skipped, Outcome(report, returns.Id));
        Assert.Equal(AdminCleanupOutcome.Skipped, Outcome(report, promoted.Id));
        Assert.Equal([$"disable {first.Id:D}"], _directory.CleanupCalls);
        Assert.Equal("512", primary.Text("userAccountControl"));
    }

    [Fact]
    public async Task A_hidden_lastLogon_is_never_fetched_another_way_and_a_nested_group_without_a_readable_SID_refuses_the_list()
    {
        _directory.DomainControllers.Add(FakeDirectory.OtherDc);
        _directory.Object(FakeDirectory.LockedBob.Summary.Id).Values["lastLogonTimestamp"] = [FileTime(Now.AddDays(-200))];
        _directory.SetSignIn(FakeDirectory.OtherDc, FakeDirectory.LockedBob.Summary.Id, lastLogon: Now.AddDays(-1));
        _policy["Admin:HiddenAttributes:0"] = "lastLogon";
        var session = await SignInAsync();

        var result = await StaleAsync(session);

        Assert.Equal(AdminSignInSource.Approximate, result.Accounts.Single(account => account.Item.Id == FakeDirectory.LockedBob.Summary.Id).Source);
        Assert.Empty(_directory.SignInReads);
        Assert.NotNull(result.ExactNote);

        var parent = _directory.AddGroup(7020, "Exempt");
        var child = _directory.AddGroup(7021, "Exempt Child");
        _directory.Object(parent).Values["member"] = [_directory.Object(child).DistinguishedName];
        _directory.Object(child).Values.Remove("objectSid");
        _policy["Cleanup:ExcludeGroups:0"] = "Exempt";
        _broker = null;
        session = await SignInAsync();
        Assert.Equal(AdminHygieneErrorCodes.ExclusionUnknown, (await Broker.SendAsync(_time, AdminHygieneOperations.Stale, new AdminStaleRequest(session))).ErrorCode);
    }

    private static AdminCleanupOutcome Outcome(CleanupReport report, Guid id) => report.Entries.Single(entry => entry.Id == id).Outcome;

    private Task<BrokerResponse> PreviewAsync(SessionRequest session, AdminBulkAction action, IEnumerable<Guid> targets, string? value = null) =>
        Broker.SendAsync(_time, AdminQueryOperations.BulkPreview, new AdminBulkPreviewRequest(session, action, [.. targets.Select(id => id.ToString("D"))], Value: value));

    private async Task<AdminBulkPlan> PlanAsync(SessionRequest session, AdminBulkAction action, IEnumerable<Guid> targets, string? value = null)
    {
        var response = await PreviewAsync(session, action, targets, value);
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<AdminBulkPlan>()!;
    }
}
