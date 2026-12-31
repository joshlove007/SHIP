using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class PasswordPolicyTests
{
    private static readonly Guid Admins = FakeDirectory.AdminsPasswordPolicyId;
    private static readonly Guid Ann = FakeDirectory.Ann.Summary.Id;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmAccountChanges"] = "EveryTime", ["Admin:ConfirmPasswordResets"] = "EveryTime" };
    private IBrokerRequestHandler? _broker;

    private static readonly PasswordSettings Strict = new(14, true, false, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(60), 5, null, TimeSpan.FromMinutes(30));

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private Task<PasswordSettingsDetails> GetAsync(SessionRequest session, Guid id) =>
        OkAsync<PasswordSettingsDetails>(PasswordPolicyOperations.Get, new AdminObjectRequest(session, id.ToString("D")));

    private Task<BrokerResponse> AppliesToAsync(SessionRequest session, bool add, params Guid[] principals) =>
        SendAsync(PasswordPolicyOperations.ChangeAppliesTo, new PasswordSettingsAppliesToRequest(session, Admins.ToString("D"), [.. principals.Select(id => id.ToString("D"))], add));

    private string? Value(Guid id, string name) => _directory.Object(id).Text(name);

    private List<int> Events() => [.. _logs.GetSnapshot().Select(record => record.Id.Id)];

    [Fact]
    public async Task The_page_lists_the_domains_settings_and_every_policy_decoded_lowest_precedence_first()
    {
        _directory.AddPasswordSettings(960, "Service accounts", 5, (PasswordSettingsText.MaximumAge, "-9223372036854775808"), (PasswordSettingsText.LockoutThreshold, "0"));
        var session = await Broker.SignInAsync(_time);

        var overview = await OkAsync<PasswordPolicyOverview>(PasswordPolicyOperations.List, session);

        Assert.Equal(new PasswordSettings(7, true, false, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(42), 0, TimeSpan.FromMinutes(30), TimeSpan.FromMinutes(30)), overview.Domain);
        Assert.Equal(["Service accounts", "Admins"], overview.Policies.Select(pso => pso.Name));
        var service = overview.Policies[0];
        Assert.Equal(5, service.Precedence);
        Assert.Null(service.Settings!.MaximumAge);
        Assert.Equal(0, service.Settings.LockoutThreshold);
        var admins = overview.Policies[1];
        Assert.Equal(new PasswordSettings(16, true, false, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(30), 5, null, TimeSpan.FromMinutes(30)), admins.Settings);
        Assert.Equal(1, admins.AppliesToCount);
        Assert.True(overview.ChangesAllowed);
        Assert.Null(overview.Note);
    }

    [Fact]
    public async Task A_policy_with_a_setting_that_isnt_valid_is_shown_as_unreadable_not_guessed()
    {
        _directory.AddPasswordSettings(960, "Odd", 5, (PasswordSettingsText.Complexity, "yes"));
        _directory.AddPasswordSettings(961, "Positive age", 6, (PasswordSettingsText.MinimumAge, "864000000000"));
        var session = await Broker.SignInAsync(_time);

        var overview = await OkAsync<PasswordPolicyOverview>(PasswordPolicyOperations.List, session);
        var odd = await GetAsync(session, overview.Policies[0].Id);

        Assert.All(overview.Policies.Take(2), pso => Assert.Null(pso.Settings));
        Assert.NotNull(odd.EditingNote);
    }

    [Fact]
    public async Task An_admin_who_cant_read_the_container_gets_the_domains_settings_and_a_note_and_direct_ldap_is_refused()
    {
        _directory.PasswordSettingsReadable = false;
        var session = await Broker.SignInAsync(_time);

        var overview = await OkAsync<PasswordPolicyOverview>(PasswordPolicyOperations.List, session);
        var create = await SendAsync(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(session, "Staff", new PasswordSettingsValues(20, null, Strict)));
        _directory.ObjectsAvailable = false;
        var direct = await SendAsync(PasswordPolicyOperations.List, session);

        Assert.NotNull(overview.Domain);
        Assert.Empty(overview.Policies);
        Assert.False(overview.ChangesAllowed);
        Assert.Equal(PasswordPolicyListOperation.UnreadableNote, overview.Note);
        Assert.Equal(PasswordPolicyErrorCodes.Unavailable, create.ErrorCode);
        Assert.Null(_directory.LastAdded);
        Assert.Equal(AdminErrorCodes.ObjectsUnavailable, direct.ErrorCode);
    }

    [Fact]
    public async Task A_policy_page_resolves_who_it_applies_to_and_only_reads_policies_in_the_container()
    {
        var session = await Broker.SignInAsync(_time);

        var admins = await GetAsync(session, Admins);
        var group = await SendAsync(PasswordPolicyOperations.Get, new AdminObjectRequest(session, FakeDirectory.StaffGroupId.ToString("D")));

        Assert.Equal([FakeDirectory.DomainAdminsGroupId], admins.AppliesTo.Select(item => item.Id));
        Assert.Equal(AdminObjectKind.Group, admins.AppliesTo[0].Kind);
        Assert.True(admins.AppliesToProtected);
        Assert.Null(admins.EditingNote);
        Assert.Equal(AdminErrorCodes.NotFound, group.ErrorCode);
    }

    [Fact]
    public async Task Creating_a_policy_writes_every_setting_the_way_active_directory_stores_them()
    {
        var session = await Broker.SignInAsync(_time);

        var created = await OkAsync<PasswordSettingsCreated>(PasswordPolicyOperations.Create,
            new PasswordSettingsCreateRequest(session, "Staff, Sales", new PasswordSettingsValues(20, " For sales ", Strict with { MaximumAge = null })));

        var added = _directory.LastAdded!;
        Assert.Equal(@"CN=Staff\, Sales," + FakeDirectory.PasswordSettingsContainerDn, added.DistinguishedName);
        Assert.Equal(PasswordSettingsText.ObjectClass, added.ObjectClass);
        var values = added.Attributes.ToDictionary(pair => pair.Key, pair => Assert.Single(pair.Value));
        Assert.Equal("20", values[PasswordSettingsText.Precedence]);
        Assert.Equal("14", values[PasswordSettingsText.MinimumLength]);
        Assert.Equal("TRUE", values[PasswordSettingsText.Complexity]);
        Assert.Equal("FALSE", values[PasswordSettingsText.ReversibleEncryption]);
        Assert.Equal("-864000000000", values[PasswordSettingsText.MinimumAge]);
        Assert.Equal("-9223372036854775808", values[PasswordSettingsText.MaximumAge]);
        Assert.Equal("-9223372036854775808", values[PasswordSettingsText.LockoutDuration]);
        Assert.Equal("-18000000000", values[PasswordSettingsText.LockoutObservationWindow]);
        Assert.Equal("For sales", values[PasswordSettingsText.Description]);
        Assert.NotNull(created.Id);
        var read = await GetAsync(session, created.Id.Value);
        Assert.Equal(Strict with { MaximumAge = null }, read.Summary.Settings);
        Assert.Empty(read.AppliesTo);
        Assert.Contains(7480, Events());
    }

    [Theory]
    [InlineData(0, 14, 1, 60, 30, 30, "Precedence")]
    [InlineData(20, 256, 1, 60, 30, 30, "MinimumLength")]
    [InlineData(20, 14, 60, 60, 30, 30, "MinimumAge")]
    [InlineData(20, 14, 1, 60, 20, 30, "LockoutDuration")]
    [InlineData(20, 14, 1, 60, 30, 0, "LockoutObservationWindow")]
    public async Task Settings_active_directory_would_refuse_are_refused_first_with_the_setting_named(
        int precedence, int length, int minimumDays, int maximumDays, int durationMinutes, int windowMinutes, string field)
    {
        var session = await Broker.SignInAsync(_time);
        var settings = Strict with
        {
            MinimumLength = length,
            MinimumAge = TimeSpan.FromDays(minimumDays),
            MaximumAge = TimeSpan.FromDays(maximumDays),
            LockoutDuration = TimeSpan.FromMinutes(durationMinutes),
            LockoutObservationWindow = TimeSpan.FromMinutes(windowMinutes),
        };

        var response = await SendAsync(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(session, "Staff", new PasswordSettingsValues(precedence, null, settings)));

        Assert.Equal(PasswordPolicyErrorCodes.InvalidSettings, response.ErrorCode);
        Assert.Contains(field, _logs.GetSnapshot().Single(record => record.Id.Id == 7484).Message, StringComparison.Ordinal);
        Assert.Null(_directory.LastAdded);
    }

    [Fact]
    public async Task Changes_need_the_policy_to_allow_them_a_recent_sign_in_and_a_name_nobody_uses()
    {
        var session = await Broker.SignInAsync(_time);
        var values = new PasswordSettingsValues(20, null, Strict);

        var taken = await SendAsync(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(session, "Admins", values));
        _time.Advance(TimeSpan.FromMinutes(16));
        var stale = await SendAsync(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(session, "Staff", values));
        var staleApply = await AppliesToAsync(session, true, Ann);

        Assert.Equal(PasswordPolicyErrorCodes.NameTaken, taken.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, staleApply.ErrorCode);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_policies_reaching_protected_accounts_or_the_admins_own_still_need_one()
    {
        _policy["Admin:RequireFreshSignIn"] = "false";
        _policy.Remove("Admin:ConfirmAccountChanges");
        _policy.Remove("Admin:ConfirmPasswordResets");
        var session = await Broker.SignInAsync(_time);
        var admins = await GetAsync(session, Admins);
        _time.Advance(TimeSpan.FromMinutes(16));

        var change = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"),
            new PasswordSettingsValues(10, null, admins.Summary.Settings!), new PasswordSettingsValues(11, null, admins.Summary.Settings!)));
        var delete = await SendAsync(PasswordPolicyOperations.Delete, new PasswordSettingsDeleteRequest(session, Admins.ToString("D"), "Admins"));
        var own = await AppliesToAsync(session, true, FakeDirectory.JordanAsTarget.Summary.Id);
        var ordinary = await AppliesToAsync(session, true, Ann);

        Assert.All([change, delete, own], response => Assert.Equal(AdminErrorCodes.ReauthenticationRequired, response.ErrorCode));
        Assert.True(ordinary.Success, ordinary.ErrorMessage);
        Assert.Equal("10", Value(Admins, PasswordSettingsText.Precedence));
    }

    [Fact]
    public async Task Turning_changes_off_keeps_the_page_and_refuses_every_change()
    {
        _policy["PasswordPolicies:AllowChanges"] = "false";
        var session = await Broker.SignInAsync(_time);
        var admins = await GetAsync(session, Admins);

        var create = await SendAsync(PasswordPolicyOperations.Create, new PasswordSettingsCreateRequest(session, "Staff", new PasswordSettingsValues(20, null, Strict)));
        var change = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"),
            new PasswordSettingsValues(10, null, admins.Summary.Settings!), new PasswordSettingsValues(11, null, admins.Summary.Settings!)));
        var apply = await AppliesToAsync(session, true, Ann);
        var delete = await SendAsync(PasswordPolicyOperations.Delete, new PasswordSettingsDeleteRequest(session, Admins.ToString("D"), "Admins"));

        Assert.False(admins.ChangesAllowed);
        Assert.All([create, change, apply, delete], response => Assert.Equal(PasswordPolicyErrorCodes.ChangesDisabled, response.ErrorCode));
        Assert.Equal("10", Value(Admins, PasswordSettingsText.Precedence));
    }

    [Fact]
    public async Task An_edit_writes_only_what_changed_by_swapping_the_exact_values_read()
    {
        var session = await Broker.SignInAsync(_time);
        var seen = (await GetAsync(session, Admins)).Summary;
        var before = new PasswordSettingsValues(seen.Precedence!.Value, seen.Description, seen.Settings!);

        var changed = await OkAsync<PasswordSettingsDetails>(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"),
            before, before with { Settings = before.Settings with { MinimumLength = 20, ReversibleEncryption = true } }));

        var modifications = _directory.LastModifications!;
        Assert.Equal([PasswordSettingsText.MinimumLength, PasswordSettingsText.ReversibleEncryption], modifications.Select(modification => modification.Name).Order());
        var length = modifications.Single(modification => modification.Name == PasswordSettingsText.MinimumLength);
        Assert.Equal("16", System.Text.Encoding.UTF8.GetString(Assert.Single(length.Remove)));
        Assert.Equal("20", System.Text.Encoding.UTF8.GetString(Assert.Single(length.Add)));
        Assert.Equal(20, changed.Summary.Settings!.MinimumLength);
        Assert.True(changed.Summary.Settings.ReversibleEncryption);
        Assert.Contains(7481, Events());
        Assert.Contains("reversible encryption turned on", _logs.GetSnapshot().Single(record => record.Id.Id == 7485).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_conflict_reads_the_policy_again_keeps_other_changes_and_refuses_a_setting_both_changed()
    {
        var session = await Broker.SignInAsync(_time);
        var seen = (await GetAsync(session, Admins)).Summary;
        var before = new PasswordSettingsValues(seen.Precedence!.Value, seen.Description, seen.Settings!);
        var wanted = before with { Settings = before.Settings with { MinimumLength = 20 } };

        // Someone else changes the lockout threshold while the first write is refused as a conflict: the retry keeps it.
        _directory.BeforeNextModify = () => _directory.Object(Admins).Values[PasswordSettingsText.LockoutThreshold] = ["3"];
        _directory.NextModifyOutcome = Ship.Broker.Core.Admin.AdminChangeOutcome.Conflict;
        await OkAsync<PasswordSettingsDetails>(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"), before, wanted));
        // Someone else changes the minimum length itself: SHIP doesn't overwrite it.
        _directory.BeforeNextModify = () => _directory.Object(Admins).Values[PasswordSettingsText.MinimumLength] = ["18"];
        var both = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"),
            wanted, wanted with { Settings = wanted.Settings with { MinimumLength = 22 } }));

        Assert.Equal("3", Value(Admins, PasswordSettingsText.LockoutThreshold));
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, both.ErrorCode);
        Assert.Equal("18", Value(Admins, PasswordSettingsText.MinimumLength));
    }

    [Fact]
    public async Task An_edit_is_checked_together_with_what_someone_else_changed_meanwhile()
    {
        var session = await Broker.SignInAsync(_time);
        var seen = (await GetAsync(session, Admins)).Summary;
        var before = new PasswordSettingsValues(seen.Precedence!.Value, seen.Description, seen.Settings!);
        // Someone else shortened the maximum age to 5 days after the admin opened the page.
        _directory.Object(Admins).Values[PasswordSettingsText.MaximumAge] = ["-4320000000000"];

        var response = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"),
            before, before with { Settings = before.Settings with { MinimumAge = TimeSpan.FromDays(7) } }));

        Assert.Equal(PasswordPolicyErrorCodes.InvalidSettings, response.ErrorCode);
        Assert.Equal("-864000000000", Value(Admins, PasswordSettingsText.MinimumAge));
    }

    [Fact]
    public async Task Times_that_arent_valid_intervals_are_refused_not_written()
    {
        var session = await Broker.SignInAsync(_time);
        var seen = (await GetAsync(session, Admins)).Summary;
        var before = new PasswordSettingsValues(seen.Precedence!.Value, seen.Description, seen.Settings!);

        var smallest = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"),
            before, before with { Settings = before.Settings with { MaximumAge = TimeSpan.MinValue } }));
        var negative = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"),
            before, before with { Settings = before.Settings with { LockoutDuration = TimeSpan.FromMinutes(-5) } }));

        Assert.All([smallest, negative], response => Assert.Equal(PasswordPolicyErrorCodes.InvalidSettings, response.ErrorCode));
        Assert.Null(_directory.LastModifications);
    }

    [Fact]
    public async Task A_policy_applies_only_to_users_and_global_security_groups_never_to_critical_objects()
    {
        var session = await Broker.SignInAsync(_time);

        var applied = await AppliesToAsync(session, true, Ann, FakeDirectory.StaffGroupId);
        var distribution = await AppliesToAsync(session, true, FakeDirectory.AllStaffListId);
        var computer = await AppliesToAsync(session, true, FakeDirectory.WorkstationId);
        var contact = await AppliesToAsync(session, true, FakeDirectory.VendorContactId);
        var krbtgt = await AppliesToAsync(session, true, FakeDirectory.Krbtgt.Summary.Id);
        var removed = await AppliesToAsync(session, false, Ann);

        Assert.True(applied.Success, applied.ErrorMessage);
        Assert.Equal(3, applied.PayloadAs<PasswordSettingsDetails>()!.AppliesTo.Count);
        Assert.All([distribution, computer, contact], response => Assert.Equal(PasswordPolicyErrorCodes.NotApplicable, response.ErrorCode));
        Assert.Equal(AdminErrorCodes.ProtectedAccount, krbtgt.ErrorCode);
        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Equal(["CN=Domain Admins,CN=Users," + FakeDirectory.DomainDn, "CN=Staff,OU=Groups," + FakeDirectory.DomainDn],
            _directory.Object(Admins).Values[PasswordSettingsText.AppliesTo]);
        Assert.Equal(2, Events().Count(id => id == 7483));
    }

    [Fact]
    public async Task A_policy_that_reaches_protected_accounts_follows_the_protected_account_setting()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        var other = _directory.AddPasswordSettings(960, "Staff", 20);
        var session = await Broker.SignInAsync(_time);
        var seen = (await GetAsync(session, Admins)).Summary;
        var before = new PasswordSettingsValues(seen.Precedence!.Value, seen.Description, seen.Settings!);

        var change = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, Admins.ToString("D"), before, before with { Precedence = 11 }));
        var delete = await SendAsync(PasswordPolicyOperations.Delete, new PasswordSettingsDeleteRequest(session, Admins.ToString("D"), "Admins"));
        var apply = await SendAsync(PasswordPolicyOperations.ChangeAppliesTo,
            new PasswordSettingsAppliesToRequest(session, other.Id.ToString("D"), [FakeDirectory.DomainAdminsGroupId.ToString("D")], true));

        Assert.All([change, delete, apply], response => Assert.Equal(AdminErrorCodes.ProtectedAccount, response.ErrorCode));
        Assert.Equal("10", Value(Admins, PasswordSettingsText.Precedence));
    }

    // Jordan can't change his password, set 25 days ago. He's in Domain Admins (Admins, precedence 10, 30 days, wins for him)
    // and Staff (Staff rules, precedence 20).
    private (Guid Jordan, Guid StaffRules) JordanCannotChangeHisPassword(int staffRulesDays)
    {
        var jordan = FakeDirectory.JordanAsTarget.Summary.Id;
        var staffRules = _directory.AddPasswordSettings(961, "Staff rules", 20, (PasswordSettingsText.MaximumAge, Interval(staffRulesDays)),
            (PasswordSettingsText.AppliesTo, "CN=Staff,OU=Groups," + FakeDirectory.DomainDn));
        _directory.CannotChangePassword.Add(jordan);
        _directory.GroupMembers["Domain Admins"] = [FakeDirectory.Jordan.Sid];
        _directory.GroupMembers["Staff"] = [FakeDirectory.Jordan.Sid];
        var account = _directory.Object(jordan).Values;
        account["pwdLastSet"] = [_time.GetUtcNow().AddDays(-25).UtcDateTime.ToFileTimeUtc().ToString(System.Globalization.CultureInfo.InvariantCulture)];
        WinsForJordan("Admins");
        return (jordan, staffRules.Id);
    }

    // msDS-ResultantPSO, as the domain controller works it out.
    private void WinsForJordan(string policy) =>
        _directory.Object(FakeDirectory.JordanAsTarget.Summary.Id).Values[PasswordSettingsText.Resultant] = [$"CN={policy},{FakeDirectory.PasswordSettingsContainerDn}"];

    private static string Interval(int days) => (-TimeSpan.FromDays(days).Ticks).ToString(System.Globalization.CultureInfo.InvariantCulture);

    // An edit of what the policy is now.
    private async Task<BrokerResponse> EditAsync(SessionRequest session, Guid id, Func<PasswordSettingsValues, PasswordSettingsValues> edit)
    {
        var seen = (await GetAsync(session, id)).Summary;
        var values = new PasswordSettingsValues(seen.Precedence!.Value, seen.Description, seen.Settings!);
        return await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, id.ToString("D"), values, edit(values)));
    }

    private static Func<PasswordSettingsValues, PasswordSettingsValues> MaximumAge(int? days) =>
        values => values with { Settings = values.Settings with { MaximumAge = days is { } value ? TimeSpan.FromDays(value) : null } };

    [Fact]
    public async Task A_change_that_would_expire_your_own_password_at_once_is_refused_while_you_cannot_change_it()
    {
        var (jordan, _) = JordanCannotChangeHisPassword(staffRulesDays: 20);
        var session = await Broker.SignInAsync(_time);

        var change = await EditAsync(session, Admins, MaximumAge(20));
        // Staff rules would win then.
        var demote = await EditAsync(session, Admins, values => values with { Precedence = 30 });
        var stopApplying = await AppliesToAsync(session, false, FakeDirectory.DomainAdminsGroupId);
        var delete = await SendAsync(PasswordPolicyOperations.Delete, new PasswordSettingsDeleteRequest(session, Admins.ToString("D"), "Admins"));
        var shortPolicy = _directory.AddPasswordSettings(962, "Short", 5, (PasswordSettingsText.MaximumAge, Interval(20)));
        var applyToSelf = await SendAsync(PasswordPolicyOperations.ChangeAppliesTo,
            new PasswordSettingsAppliesToRequest(session, shortPolicy.Id.ToString("D"), [jordan.ToString("D")], true));

        Assert.All([change, demote, stopApplying, delete, applyToSelf], response => Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode));
        Assert.Contains("your own password would expire right away", change.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(("10", Interval(30)), (Value(Admins, PasswordSettingsText.Precedence), Value(Admins, PasswordSettingsText.MaximumAge)));
        Assert.Equal(["CN=Domain Admins,CN=Users," + FakeDirectory.DomainDn], _directory.Object(Admins).Values[PasswordSettingsText.AppliesTo]);
        Assert.False(_directory.Object(shortPolicy.Id).Values.ContainsKey(PasswordSettingsText.AppliesTo));
    }

    [Fact]
    public async Task A_change_that_leaves_your_own_password_valid_goes_ahead_unless_something_can_not_be_checked()
    {
        var (jordan, staffRules) = JordanCannotChangeHisPassword(staffRulesDays: 40);
        // It loses to Admins and Staff rules, so only matters when SHIP can't see that.
        _directory.AddPasswordSettings(962, "Hidden", 50, (PasswordSettingsText.MaximumAge, Interval(20)),
            (PasswordSettingsText.AppliesTo, "CN=Staff,OU=Groups," + FakeDirectory.DomainDn));
        var session = await Broker.SignInAsync(_time);

        var promote = await EditAsync(session, Admins, values => values with { Precedence = 1 });
        var lengthen = await EditAsync(session, Admins, MaximumAge(800));
        // The domain controller says Staff rules wins, not what SHIP works out: any policy might, so shortening it is refused.
        WinsForJordan("Staff rules");
        var mismatch = await EditAsync(session, staffRules, MaximumAge(20));
        WinsForJordan("Admins");
        _directory.AttributesUnreadable.Add("pwdLastSet");
        var passwordAgeHidden = await EditAsync(session, Admins, MaximumAge(700));
        _directory.AttributesUnreadable.Clear();
        _directory.AttributesUnreadable.Add(PasswordSettingsText.AppliesTo);
        var appliesToHidden = await EditAsync(session, Admins, values => values with { Precedence = 30 });
        _directory.AttributesUnreadable.Clear();
        // What wins for Jordan can't be read: Staff rules losing to Admins can't be taken on trust.
        _directory.ResultantPolicyFailure = new InvalidOperationException("The connection to the DC dropped.");
        var resultantUnreadable = await EditAsync(session, staffRules, MaximumAge(20));
        _directory.ResultantPolicyFailure = null;
        var demote = await EditAsync(session, Admins, values => values with { Precedence = 30 });
        WinsForJordan("Staff rules");
        var never = await EditAsync(session, staffRules, MaximumAge(null));
        for (var i = 0; i < PasswordPolicyOverview.MaxPolicies; i++)
        {
            _directory.AddPasswordSettings(1000 + i, $"Filler {i}", 100 + i);
        }

        var tooMany = await EditAsync(session, Admins, MaximumAge(900));
        _directory.CannotChangePassword.Remove(jordan);
        var canChange = await EditAsync(session, Admins, MaximumAge(20));

        Assert.All([promote, lengthen, demote, never, canChange], response => Assert.True(response.Success, response.ErrorMessage));
        Assert.All([mismatch, passwordAgeHidden, appliesToHidden, resultantUnreadable, tooMany], response => Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode));
        Assert.Equal(("30", Interval(20)), (Value(Admins, PasswordSettingsText.Precedence), Value(Admins, PasswordSettingsText.MaximumAge)));
    }

    [Fact]
    public async Task A_policy_someone_else_changes_while_it_is_checked_is_refused_as_changed()
    {
        var (_, staffRules) = JordanCannotChangeHisPassword(staffRulesDays: 40);
        var session = await Broker.SignInAsync(_time);
        // Another admin shortens Staff rules while SHIP checks the promotion, which would then make it win for Jordan.
        _directory.BeforeContainerRead = () => _directory.Object(staffRules).Values[PasswordSettingsText.MaximumAge] = [Interval(20)];

        var promote = await EditAsync(session, staffRules, values => values with { Precedence = 5 });

        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, promote.ErrorCode);
        Assert.Equal("20", Value(staffRules, PasswordSettingsText.Precedence));
    }

    [Fact]
    public async Task A_policy_you_cannot_see_winning_for_you_holds_up_a_change_that_would_otherwise_go_ahead()
    {
        JordanCannotChangeHisPassword(staffRulesDays: 40);
        var secret = _directory.AddPasswordSettings(963, "Secret", 1, (PasswordSettingsText.MaximumAge, Interval(28)),
            (PasswordSettingsText.AppliesTo, FakeDirectory.JordanAsTarget.DistinguishedName));
        WinsForJordan("Secret");
        var session = await Broker.SignInAsync(_time);

        var visible = await EditAsync(session, Admins, MaximumAge(35));
        _directory.HiddenFromAdmins.Add(secret.Id);
        var hidden = await EditAsync(session, Admins, MaximumAge(36));

        Assert.True(visible.Success, visible.ErrorMessage);
        Assert.Equal(AdminErrorCodes.SelfAction, hidden.ErrorCode);
        Assert.Equal(Interval(35), Value(Admins, PasswordSettingsText.MaximumAge));
    }

    [Fact]
    public async Task Who_a_policy_applies_to_counts_as_protected_when_the_broker_policy_hides_it()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        _policy["Admin:HiddenAttributes:0"] = PasswordSettingsText.AppliesTo;
        var other = _directory.AddPasswordSettings(960, "Staff", 20, (PasswordSettingsText.AppliesTo, "CN=Staff,OU=Groups," + FakeDirectory.DomainDn));
        var session = await Broker.SignInAsync(_time);
        var details = await GetAsync(session, other.Id);
        var before = new PasswordSettingsValues(20, null, details.Summary.Settings!);

        var change = await SendAsync(PasswordPolicyOperations.Change, new PasswordSettingsChangeRequest(session, other.Id.ToString("D"), before, before with { Precedence = 21 }));

        Assert.True(details.AppliesToProtected);
        Assert.Empty(details.AppliesTo);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, change.ErrorCode);
        Assert.DoesNotContain(PasswordSettingsText.AppliesTo, _directory.RequestedAttributes, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Deleting_a_policy_needs_its_name_and_never_one_protected_from_deletion()
    {
        var staff = _directory.AddPasswordSettings(960, "Staff", 20);
        var locked = _directory.AddPasswordSettings(961, "Locked", 21);
        _directory.Object(locked.Id).ProtectedFromDeletion = true;
        var session = await Broker.SignInAsync(_time);

        var wrong = await SendAsync(PasswordPolicyOperations.Delete, new PasswordSettingsDeleteRequest(session, staff.Id.ToString("D"), "staff"));
        var protectedOne = await SendAsync(PasswordPolicyOperations.Delete, new PasswordSettingsDeleteRequest(session, locked.Id.ToString("D"), "Locked"));
        var deleted = await OkAsync<PasswordSettingsDeleted>(PasswordPolicyOperations.Delete, new PasswordSettingsDeleteRequest(session, staff.Id.ToString("D"), "Staff"));

        Assert.Equal(PasswordPolicyErrorCodes.ConfirmationMismatch, wrong.ErrorCode);
        Assert.Equal(PasswordPolicyErrorCodes.ProtectedFromDeletion, protectedOne.ErrorCode);
        Assert.Equal("Staff", deleted.Name);
        Assert.Equal([$"delete {staff.Id} by jordan.langley"], _directory.LifecycleCalls);
        Assert.Contains(7482, Events());
    }

    [Fact]
    public async Task Changing_your_own_password_shows_your_policys_rules_without_its_name()
    {
        _directory.Object(FakeDirectory.JordanAsTarget.Summary.Id).Values[PasswordSettingsText.Resultant] = ["CN=Admins," + FakeDirectory.PasswordSettingsContainerDn];
        var session = await Broker.SignInAsync(_time);

        var response = await SendAsync(PasswordPolicyOperations.Own, session);

        var own = response.PayloadAs<OwnPasswordPolicy>()!;
        Assert.Equal(new PasswordPolicy(16, true, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(30)), own.Policy);
        Assert.True(own.FineGrained);
        Assert.DoesNotContain("Admins", response.Payload.ToString(), StringComparison.Ordinal);
        Assert.Equal(["jordan.langley"], _directory.ResultantPolicyReads);
    }

    [Fact]
    public async Task Your_own_rules_are_the_domains_when_no_policy_applies_its_turned_off_or_it_cant_be_read()
    {
        var session = await Broker.SignInAsync(_time);
        var none = (await OkAsync<OwnPasswordPolicy>(PasswordPolicyOperations.Own, session));
        _directory.ResultantPolicyFailure = new InvalidOperationException("The DC is busy.");
        var failed = (await OkAsync<OwnPasswordPolicy>(PasswordPolicyOperations.Own, session));
        var forged = await SendAsync(PasswordPolicyOperations.Own, new SessionRequest("t1.forged.x", TestBroker.PortalSession));

        Assert.Equal(FakeDirectory.Policy, none.Policy);
        Assert.False(none.FineGrained);
        Assert.Equal(FakeDirectory.Policy, failed.Policy);
        Assert.True(failed.FineGrainedUnreadable);
        Assert.Contains(7486, Events());
        Assert.Equal(BrokerErrorCodes.InvalidSession, forged.ErrorCode);
    }

    [Theory]
    [InlineData("false")]
    [InlineData("maybe")]
    public async Task Your_own_rules_are_the_domains_when_showing_them_is_off_or_the_section_cant_be_used(string show)
    {
        _policy["PasswordPolicies:ShowOwnPolicy"] = show;
        _directory.Object(FakeDirectory.JordanAsTarget.Summary.Id).Values[PasswordSettingsText.Resultant] = ["CN=Admins," + FakeDirectory.PasswordSettingsContainerDn];
        var session = await Broker.SignInAsync(_time);

        var own = await OkAsync<OwnPasswordPolicy>(PasswordPolicyOperations.Own, session);

        Assert.Equal(FakeDirectory.Policy, own.Policy);
        Assert.False(own.FineGrained);
        Assert.Empty(_directory.ResultantPolicyReads);
    }

    [Theory]
    [InlineData(PasswordPolicyOperations.Create)]
    [InlineData(PasswordPolicyOperations.Change)]
    [InlineData(PasswordPolicyOperations.Delete)]
    [InlineData(PasswordPolicyOperations.ChangeAppliesTo)]
    public async Task Password_policy_changes_wait_for_other_directory_changes(string operation)
    {
        // Another change holds the lock, and this request may wait no time at all for it.
        IDisposable? held = null;
        var broker = TestBroker.Create(_directory, _time, policy: _policy, built: provider =>
            held = provider.GetService(typeof(Ship.Broker.Core.Operations.DirectoryWriteLock)) is Ship.Broker.Core.Operations.DirectoryWriteLock writes
                ? writes.TryEnterAsync(TimeSpan.Zero, TestContext.Current.CancellationToken).GetAwaiter().GetResult()
                : null);
        var now = _time.GetUtcNow();

        var response = await broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), operation, now, now, null), TestContext.Current.CancellationToken);

        Assert.NotNull(held);
        Assert.Equal(BrokerErrorCodes.Busy, response.ErrorCode);
        held.Dispose();
    }
}
