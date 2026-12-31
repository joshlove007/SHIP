using System.Buffers.Binary;
using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Tests.Broker;

public class AdminAccountTests
{
    private const string WorkdayHours = "00FF0000FF0000FF0000FF0000FF0000FF0000FF00";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeMailer _mailer = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmAccountChanges"] = "EveryTime", ["Admin:ConfirmPasswordResets"] = "EveryTime" };
    private IBrokerRequestHandler? _broker;

    private static readonly Guid Ann = FakeDirectory.Ann.Summary.Id;
    private static readonly Guid Bob = FakeDirectory.LockedBob.Summary.Id;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
        services: services => services.AddSingleton<IBrokerMailer>(_mailer));

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);

    private static string Id(Guid id) => id.ToString("D");

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private Task<AdminAccountTab> TabAsync(SessionRequest session, Guid user) =>
        OkAsync<AdminAccountTab>(AdminAccountOperations.Get, new AdminObjectRequest(session, Id(user)));

    private Task<BrokerResponse> ChangeAsync(SessionRequest session, Guid user, AdminAccountState seen, AdminAccountState wanted) =>
        SendAsync(AdminAccountOperations.Change, new AdminAccountChangeRequest(session, Id(user), seen, wanted));

    private List<string> Modifies() => [.. _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal))];

    private string? Value(Guid user, string name) => _directory.Object(user).Text(name);

    private void Set(Guid user, string name, string value) => _directory.Object(user).Values[name] = [value];

    [Fact]
    public async Task The_account_tab_reads_options_expiry_logon_hours_workstations_and_cannot_change_password()
    {
        Set(Ann, "userAccountControl", "66048");
        Set(Ann, "msDS-SupportedEncryptionTypes", "24");
        Set(Ann, "accountExpires", "134102304000000000");
        Set(Ann, "logonHours", WorkdayHours);
        Set(Ann, "userWorkstations", "WS-ANN,LAB-01");
        Set(Ann, "pwdLastSet", "0");
        _directory.CannotChangePassword.Add(Ann);

        var tab = await TabAsync(await SignInAsync(), Ann);

        Assert.Equal(new AdminAccountOptions(PasswordNeverExpires: true, Aes128: true, Aes256: true), tab.State.Options);
        // pwdLastSet is 0, but Windows ignores it while the password never expires.
        Assert.False(tab.State.MustChangePassword);
        Assert.True(tab.State.CannotChangePassword);
        Assert.Equal(134102304000000000, tab.State.AccountExpires);
        Assert.Equal(WorkdayHours, tab.State.LogonHours);
        Assert.Equal(["WS-ANN", "LAB-01"], tab.State.Workstations);
        Assert.Equal(66048, tab.UserAccountControl);
        Assert.Null(tab.EditingNote);
        Assert.Empty(tab.Locked);
        Assert.Empty(tab.Unread);
    }

    [Fact]
    public async Task An_account_that_became_protected_meanwhile_is_checked_again_before_the_retry()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        // Changing "Log on to" on an ordinary account needs no recent sign-in; any change to a protected one does.
        _time.Advance(TimeSpan.FromMinutes(16));
        // Between SHIP's read and its write someone adds Ann to Domain Admins, and the write conflicts.
        _directory.BeforeNextModify = () => Set(Ann, "adminCount", "1");
        _directory.NextModifyOutcome = AdminChangeOutcome.Conflict;

        var response = await ChangeAsync(session, Ann, seen, seen with { Workstations = ["WS-ANN"] });

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, response.ErrorCode);
        Assert.Single(Modifies());
        Assert.Null(Value(Ann, "userWorkstations"));
    }

    [Fact]
    public async Task An_unreadable_userAccountControl_shows_the_account_disabled_and_locks_its_options()
    {
        Set(Ann, "userAccountControl", "not-a-number");
        var session = await SignInAsync();

        var tab = await TabAsync(session, Ann);
        var response = await ChangeAsync(session, Ann, tab.State, tab.State with { Options = tab.State.Options with { Disabled = false } });

        Assert.True(tab.State.Options.Disabled);
        Assert.Contains(AdminAccountFields.Options, tab.Locked.Keys);
        Assert.Contains(AdminAccountFields.MustChangePassword, tab.Locked.Keys);
        Assert.NotNull(response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Options_change_bit_by_bit_on_the_value_read_now_so_a_change_made_meanwhile_is_kept()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        // Someone else requires a smart card after the admin opened the tab.
        Set(Ann, "userAccountControl", "262656");

        var response = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { PasswordNeverExpires = true } });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal((0x200 | 0x40000 | 0x10000).ToString(CultureInfo.InvariantCulture), Value(Ann, "userAccountControl"));
        var swap = Assert.Single(_directory.LastModifications!);
        Assert.Equal(["262656"], swap.Remove.Select(System.Text.Encoding.UTF8.GetString));
        Assert.True(response.PayloadAs<AdminAccountTab>()!.State.Options is { PasswordNeverExpires: true, SmartCardRequired: true });
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7101 && record.Message.Contains("password never expires on", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_saved_change_that_cannot_be_read_back_says_it_was_saved()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        // Ann is hidden from the admin between the change and reading it back.
        _directory.BeforeNextModify = () => _directory.HiddenFromAdmins.Add(Ann);

        var response = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { NotDelegated = true } });

        Assert.Equal(AdminErrorCodes.SavedButUnreadable, response.ErrorCode);
        Assert.Equal((0x200 | 0x100000).ToString(CultureInfo.InvariantCulture), Value(Ann, "userAccountControl"));
    }

    [Fact]
    public async Task A_permission_change_that_cannot_be_checked_afterwards_says_it_was_saved_and_nothing_builds_on_it()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        // "User cannot change password" is written, but reading Ann's permissions back afterwards fails.
        _directory.NextPermissionsOutcome = AdminChangeOutcome.Unverified;

        var last = await ChangeAsync(session, Ann, seen, seen with { CannotChangePassword = true, Options = seen.Options with { NotDelegated = true } });

        Assert.Equal(AdminErrorCodes.SavedButUnreadable, last.ErrorCode);
        Assert.Equal((0x200 | 0x100000).ToString(CultureInfo.InvariantCulture), Value(Ann, "userAccountControl"));

        // Turning it off goes first: must change isn't set on top of a permission SHIP couldn't confirm.
        _directory.CannotChangePassword.Add(Bob);
        var bob = (await TabAsync(session, Bob)).State;
        _directory.NextPermissionsOutcome = AdminChangeOutcome.Unverified;

        var first = await ChangeAsync(session, Bob, bob, bob with { CannotChangePassword = false, MustChangePassword = true });

        Assert.Equal(AdminErrorCodes.PartiallyApplied, first.ErrorCode);
        Assert.NotEqual("0", Value(Bob, "pwdLastSet"));
    }

    [Fact]
    public async Task An_organization_change_that_cannot_be_read_back_says_it_was_saved()
    {
        var session = await SignInAsync();
        // Ann is hidden from the admin between the change and reading it back.
        _directory.BeforeNextModify = () => _directory.HiddenFromAdmins.Add(Ann);

        var response = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Ann), [new AdminAttributeEdit("title", [], ["Engineer"])]));

        Assert.Equal(AdminErrorCodes.SavedButUnreadable, response.ErrorCode);
        Assert.Equal("Engineer", Value(Ann, "title"));
    }

    [Fact]
    public void A_permissions_retry_starts_from_a_fresh_read_and_keeps_what_others_added_meanwhile()
    {
        var owner = Sid(1, 5, 32, 544);
        var mine = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 1111));
        var theirs = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 2222));
        var later = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 3333));
        byte[] With(byte[] descriptor, byte[] entry)
        {
            var (control, ownerSid, group, sacl, dacl) = ChangePasswordRights.Read(descriptor);
            return ChangePasswordRights.Write(control, ownerSid, group, sacl, [.. dacl, ChangePasswordRights.Read(Descriptor(owner, entry)).Dacl[0]]);
        }

        var store = Descriptor(owner);
        var reads = 0;
        var writes = 0;
        // The first write is overwritten by someone else's; after SHIP reads that back, they add another entry.
        byte[] Read() => ++reads == 3 ? store = Descriptor(owner, theirs, later) : store;

        var outcome = DaclWrite.Apply(Guid.NewGuid(), Read, descriptor => DaclEdit.To(With(descriptor, mine)),
            updated => store = ++writes == 1 ? Descriptor(owner, theirs) : updated, AdminChangeOutcome.NotFound);

        Assert.Equal(AdminChangeOutcome.Done, outcome);
        Assert.Equal(3, ChangePasswordRights.Read(store).Dacl.Count);
    }

    [Fact]
    public void A_permissions_write_that_cannot_be_read_back_is_unverified_never_failed()
    {
        var owner = Sid(1, 5, 32, 544);
        var deny = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 1111));
        byte[]? store = Descriptor(owner);
        var writes = 0;

        var gone = DaclWrite.Apply(Guid.NewGuid(), () => store, _ => DaclEdit.To(Descriptor(owner, deny)), _ => { writes++; store = null; }, AdminChangeOutcome.NotFound);
        store = Descriptor(owner);
        var dropped = DaclWrite.Apply(Guid.NewGuid(), () => writes < 2 ? store : throw new InvalidOperationException("The connection to the DC dropped."),
            _ => DaclEdit.To(Descriptor(owner, deny)), _ => writes++, AdminChangeOutcome.NotFound);
        var malformed = DaclWrite.Apply(Guid.NewGuid(), () => writes < 3 ? store : [1, 2, 3], _ => DaclEdit.To(Descriptor(owner, deny)), _ => writes++, AdminChangeOutcome.NotFound);

        // The write is read back overwritten by someone else's, and the fresh read for the retry doesn't parse: too short, or
        // full length but not a descriptor.
        var theirs = Descriptor(owner, Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 2222)));
        // Both with an edit that throws and with the Account tab's own, which answers Failed for a copy it can't read.
        var refused = new List<string>();
        var accountTab = ChangePasswordRights.Edit(deny: true, token: null, (result, _) => refused.Add(result));
        AdminChangeOutcome Retried(byte[] fresh, Func<byte[], DaclEdit> edit)
        {
            var reads = 0;
            return DaclWrite.Apply(Guid.NewGuid(), () => ++reads switch { 1 => Descriptor(owner), 2 => theirs, _ => fresh }, edit, _ => writes++, AdminChangeOutcome.NotFound);
        }

        DaclEdit Throwing(byte[] descriptor) => DaclEdit.To(ChangePasswordRights.Apply(descriptor, deny: true));
        var retried = new[] { Retried([1, 2, 3], Throwing), Retried(new byte[20], Throwing), Retried([1, 2, 3], accountTab), Retried(new byte[20], accountTab) };

        Assert.Equal((AdminChangeOutcome.Unverified, AdminChangeOutcome.Unverified, AdminChangeOutcome.Unverified, 7), (gone, dropped, malformed, writes));
        Assert.All(retried, outcome => Assert.Equal(AdminChangeOutcome.Unverified, outcome));
        Assert.Equal(["permissions SHIP can't read", "permissions SHIP can't read"], refused);
        Assert.Equal(AdminChangeOutcome.Failed, DaclWrite.Apply(Guid.NewGuid(), () => new byte[20], accountTab, _ => writes++, AdminChangeOutcome.NotFound));
    }

    [Fact]
    public async Task A_swap_that_loses_a_race_is_read_again_and_tried_again()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        _directory.NextModifyOutcome = AdminChangeOutcome.Conflict;

        var response = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { NotDelegated = true } });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(2, Modifies().Count);
        Assert.Equal((0x200 | 0x100000).ToString(CultureInfo.InvariantCulture), Value(Ann, "userAccountControl"));
    }

    [Fact]
    public async Task A_retry_allows_changing_the_password_again_when_someone_denied_it_meanwhile()
    {
        _directory.CannotChangePassword.Add(Ann);
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        // After SHIP allows it, another admin denies it again and the attribute write loses a race.
        _directory.BeforeNextModify = () => _directory.CannotChangePassword.Add(Ann);
        _directory.NextModifyOutcome = AdminChangeOutcome.Conflict;
        var response = await ChangeAsync(session, Ann, seen, seen with { CannotChangePassword = false, MustChangePassword = true });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.DoesNotContain(Ann, _directory.CannotChangePassword);
        Assert.Equal("0", Value(Ann, "pwdLastSet"));
        Assert.Equal(2, _directory.AdminCalls.Count(call => call.Contains("cannot change password off", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Des_is_never_turned_on_and_options_that_contradict_each_other_are_refused()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var des = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { UseDesKeyOnly = true } });
        var neverExpires = await ChangeAsync(session, Ann, seen, seen with { MustChangePassword = true, Options = seen.Options with { PasswordNeverExpires = true } });
        var cannotChange = await ChangeAsync(session, Ann, seen, seen with { MustChangePassword = true, CannotChangePassword = true });
        var nothing = await ChangeAsync(session, Ann, seen, seen);

        Assert.Equal(AdminErrorCodes.InvalidValue, des.ErrorCode);
        Assert.Contains("DES", des.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.ConflictingOptions, neverExpires.ErrorCode);
        Assert.Equal(AdminErrorCodes.ConflictingOptions, cannotChange.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, nothing.ErrorCode);
        Assert.Empty(Modifies());
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("permissions", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Des_can_be_turned_off()
    {
        Set(Ann, "userAccountControl", (0x200 | 0x200000).ToString(CultureInfo.InvariantCulture));
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { UseDesKeyOnly = false } });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal("512", Value(Ann, "userAccountControl"));
    }

    [Fact]
    public async Task Expiry_logon_hours_and_workstations_are_written_and_must_still_be_what_the_admin_saw()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Bob)).State;
        var endOfMarch = new DateTime(2027, 4, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();

        var response = await ChangeAsync(session, Bob, seen, seen with { AccountExpires = endOfMarch, LogonHours = WorkdayHours, Workstations = ["WS-BOB", "LAB-01"] });
        Assert.True(response.Success, response.ErrorMessage);
        var changed = response.PayloadAs<AdminAccountTab>()!.State;
        Set(Bob, "userWorkstations", "WS-OTHER");
        var stale = await ChangeAsync(session, Bob, changed, changed with { Workstations = [] });
        var cleared = await ChangeAsync(session, Bob, changed with { Workstations = ["WS-OTHER"] }, changed with { LogonHours = null, Workstations = [], AccountExpires = AccountRestrictions.NeverExpires });

        Assert.Equal(endOfMarch, changed.AccountExpires);
        Assert.Equal(WorkdayHours, changed.LogonHours);
        Assert.Equal(["WS-BOB", "LAB-01"], changed.Workstations);
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, stale.ErrorCode);
        Assert.True(cleared.Success, cleared.ErrorMessage);
        Assert.Null(Value(Bob, "logonHours"));
        Assert.Null(Value(Bob, "userWorkstations"));
        Assert.Equal("9223372036854775807", Value(Bob, "accountExpires"));
        // None of these need a recent sign-in, and Bob's other attributes are left alone.
        Assert.Equal("Support Engineer", Value(Bob, "title"));
    }

    [Theory]
    [InlineData("WS ANN")]
    [InlineData("WORKSTATION-NUMBER-1")]
    [InlineData(".hidden")]
    [InlineData("a\\b")]
    public async Task Log_on_to_takes_netbios_names_only(string name)
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { Workstations = [name] });
        var tooMany = await ChangeAsync(session, Ann, seen, seen with { Workstations = [.. Enumerable.Range(1, 65).Select(i => $"WS-{i}")] });
        var twice = await ChangeAsync(session, Ann, seen, seen with { Workstations = ["WS-1", "ws-1"] });

        Assert.Equal(AdminErrorCodes.InvalidValue, response.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, tooMany.ErrorCode);
        Assert.Equal(AdminErrorCodes.InvalidValue, twice.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Theory]
    [InlineData(1L)]
    [InlineData(-5L)]
    public async Task Expiry_must_be_never_or_a_real_date(long value)
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { AccountExpires = value });

        Assert.Equal(AdminErrorCodes.InvalidValue, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Must_change_writes_pwdLastSet_and_cannot_change_edits_the_permissions_with_a_recent_sign_in()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var mustChange = await ChangeAsync(session, Ann, seen, seen with { MustChangePassword = true });
        var pwdLastSet = Value(Ann, "pwdLastSet");
        _time.Advance(TimeSpan.FromMinutes(16));
        var afterMustChange = mustChange.PayloadAs<AdminAccountTab>()!.State;
        var stale = await ChangeAsync(session, Ann, afterMustChange, afterMustChange with { MustChangePassword = false, CannotChangePassword = true });
        var expiryOnly = await ChangeAsync(session, Ann, afterMustChange, afterMustChange with { MustChangePassword = false });
        var fresh = await SignInAsync();
        var current = (await TabAsync(fresh, Ann)).State;
        var cannotChange = await ChangeAsync(fresh, Ann, current, current with { CannotChangePassword = true });

        Assert.True(mustChange.Success, mustChange.ErrorMessage);
        Assert.Equal("0", pwdLastSet);
        Assert.True(afterMustChange.MustChangePassword);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.True(expiryOnly.Success, expiryOnly.ErrorMessage);
        Assert.Equal("-1", Value(Ann, "pwdLastSet"));
        Assert.True(cannotChange.Success, cannotChange.ErrorMessage);
        Assert.Contains(Ann, _directory.CannotChangePassword);
        Assert.True(cannotChange.PayloadAs<AdminAccountTab>()!.State.CannotChangePassword);
        Assert.Single(_directory.AdminCalls, call => call.StartsWith("permissions", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Allowing_the_user_to_change_their_password_again_goes_first_so_a_failure_changes_nothing()
    {
        _directory.CannotChangePassword.Add(Ann);
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        _directory.NextPermissionsOutcome = AdminChangeOutcome.AccessDenied;

        var response = await ChangeAsync(session, Ann, seen, seen with { CannotChangePassword = false, MustChangePassword = true });

        Assert.Equal(AdminErrorCodes.AccessDenied, response.ErrorCode);
        Assert.Empty(Modifies());
        Assert.NotEqual("0", Value(Ann, "pwdLastSet"));
    }

    [Fact]
    public async Task An_unusual_logon_hours_value_left_alone_doesnt_stop_other_changes()
    {
        Set(Ann, "logonHours", "FF00");
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { Disabled = true } });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal("FF00", Value(Ann, "logonHours"));
        Assert.Equal("514", Value(Ann, "userAccountControl"));
    }

    [Fact]
    public async Task A_permissions_change_that_fails_after_saved_attributes_is_reported_as_partial()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        _directory.NextPermissionsOutcome = AdminChangeOutcome.AccessDenied;

        var response = await ChangeAsync(session, Ann, seen, seen with { LogonHours = WorkdayHours, CannotChangePassword = true });

        Assert.Equal(AdminErrorCodes.PartiallyApplied, response.ErrorCode);
        Assert.Contains("permission", response.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(WorkdayHours, Value(Ann, "logonHours"));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7402);
    }

    [Fact]
    public async Task Cannot_change_password_someone_else_set_meanwhile_is_left_alone_by_other_changes()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;
        _directory.CannotChangePassword.Add(Ann);
        _time.Advance(TimeSpan.FromMinutes(16));

        var response = await ChangeAsync(session, Ann, seen, seen with { LogonHours = WorkdayHours });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Contains(Ann, _directory.CannotChangePassword);
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("permissions", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Turning_off_never_expires_counts_a_waiting_must_change_against_cannot_change()
    {
        Set(Ann, "userAccountControl", (0x200 | 0x10000).ToString(CultureInfo.InvariantCulture));
        Set(Ann, "pwdLastSet", "0");
        _directory.CannotChangePassword.Add(Ann);
        var session = await SignInAsync();
        var tab = await TabAsync(session, Ann);

        var response = await ChangeAsync(session, Ann, tab.State, tab.State with { Options = tab.State.Options with { PasswordNeverExpires = false } });

        Assert.True(tab.MustChangeWaiting);
        Assert.False(tab.State.MustChangePassword);
        Assert.Equal(AdminErrorCodes.ConflictingOptions, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Admins_cant_change_their_own_account_settings()
    {
        var session = await SignInAsync();
        var self = FakeDirectory.JordanAsTarget.Summary.Id;
        var tab = await TabAsync(session, self);

        var response = await ChangeAsync(session, self, tab.State, tab.State with { LogonHours = WorkdayHours });

        Assert.Equal(AdminAccountTabs.SelfNote, tab.EditingNote);
        Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    private static readonly Guid Self = FakeDirectory.JordanAsTarget.Summary.Id;

    private Task<BrokerResponse> EditAsync(SessionRequest session, Guid target, bool confirm, params AdminAttributeEdit[] edits) =>
        SendAsync(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(session, Id(target), edits, confirm));

    [Fact]
    public async Task With_self_changes_on_admins_change_their_own_protected_account_and_other_protected_accounts_stay_off()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        _policy["Admin:AllowProtectedAccounts"] = "false";
        Set(Self, "adminCount", "1");
        var session = await SignInAsync();
        var tab = await TabAsync(session, Self);
        var dana = await TabAsync(session, FakeDirectory.ProtectedDana.Summary.Id);

        var response = await ChangeAsync(session, Self, tab.State, tab.State with { Options = tab.State.Options with { Aes256 = true } });
        var title = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Self), [new AdminAttributeEdit("title", [], ["Owner"])]));
        var other = await ChangeAsync(session, FakeDirectory.ProtectedDana.Summary.Id, dana.State, dana.State with { Options = dana.State.Options with { Aes256 = true } });

        Assert.True(tab.OwnAccount);
        Assert.Null(tab.EditingNote);
        Assert.NotNull(dana.EditingNote);
        Assert.True(response.Success, response.ErrorMessage);
        Assert.True(title.Success, title.ErrorMessage);
        Assert.Equal("16", Value(Self, "msDS-SupportedEncryptionTypes"));
        Assert.Equal("Owner", Value(Self, "title"));
        Assert.Equal(AdminErrorCodes.ProtectedAccount, other.ErrorCode);
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 7602));
    }

    [Theory]
    [InlineData("otherMailbox", "ann@new.example")]
    [InlineData("mobile", "+1 555 010 0199")]
    public async Task Changing_anyones_recovery_details_needs_a_recent_sign_in(string attribute, string value)
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));
        AdminAttributeEdit[] edit = [new(attribute, [], [value])];

        var all = await EditAsync(session, Ann, confirm: false, edit);
        var organization = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Ann), edit));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, all.ErrorCode);
        // The recovery email isn't on the Organization tab at all, so it's refused there either way.
        Assert.False(organization.Success);
        if (attribute == "mobile")
        {
            Assert.Equal(AdminErrorCodes.ReauthenticationRequired, organization.ErrorCode);
        }

        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Changes_to_your_own_account_always_need_a_recent_sign_in()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var own = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Self), [new AdminAttributeEdit("title", [], ["Owner"])]));
        var ann = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Ann), [new AdminAttributeEdit("title", [], ["Engineer"])]));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, own.ErrorCode);
        Assert.True(ann.Success, ann.ErrorMessage);
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task Admins_still_cant_disable_themselves_change_their_primary_group_or_be_made_to_change_a_password_they_cant()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        _directory.CannotChangePassword.Add(Self);
        var session = await SignInAsync();
        var tab = await TabAsync(session, Self);
        var pwdLastSet = Value(Self, "pwdLastSet")!;

        var disable = await ChangeAsync(session, Self, tab.State, tab.State with { Options = tab.State.Options with { Disabled = true } });
        var disableBit = await EditAsync(session, Self, true, new AdminAttributeEdit("userAccountControl", ["512"], ["514"]));
        var primaryGroup = await EditAsync(session, Self, true, new AdminAttributeEdit("primaryGroupID", ["513"], ["512"]));
        var mustChange = await EditAsync(session, Self, true, new AdminAttributeEdit("pwdLastSet", [pwdLastSet], ["0"]));
        var mustAndCannot = await ChangeAsync(session, Self, tab.State, tab.State with { MustChangePassword = true });

        Assert.Equal(AdminErrorCodes.SelfAction, disable.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, disableBit.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, primaryGroup.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, mustChange.ErrorCode);
        Assert.Equal(AdminErrorCodes.ConflictingOptions, mustAndCannot.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Your_own_account_never_ends_up_having_to_change_a_password_it_may_not_or_might_not_change()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        Set(Self, "userAccountControl", (0x200 | 0x10000).ToString(CultureInfo.InvariantCulture));
        Set(Self, "pwdLastSet", "0");
        _directory.PermissionsUnreadable.Add(Self);
        var session = await SignInAsync();
        var tab = await TabAsync(session, Self);

        // "Must change" is waiting behind "Password never expires"; turning that off would make it count.
        var neverExpiresOff = await ChangeAsync(session, Self, tab.State, tab.State with { Options = tab.State.Options with { PasswordNeverExpires = false } });
        var bitOff = await EditAsync(session, Self, true, new AdminAttributeEdit("userAccountControl", ["66048"], ["512"]));

        Assert.True(tab.MustChangeWaiting);
        // The Account tab's rule for every account (must change with cannot change, or unknown) answers first.
        Assert.Equal(AdminErrorCodes.ConflictingOptions, neverExpiresOff.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, bitOff.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task A_pwdLastSet_that_cant_be_read_counts_as_must_change_for_your_own_account()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        Set(Self, "userAccountControl", (0x200 | 0x10000).ToString(CultureInfo.InvariantCulture));
        _directory.Object(Self).Values.Remove("pwdLastSet");
        _directory.PermissionsUnreadable.Add(Self);
        var session = await SignInAsync();

        // Without pwdLastSet SHIP can't tell whether turning off "Password never expires" makes "must change" count.
        var bitOff = await EditAsync(session, Self, true, new AdminAttributeEdit("userAccountControl", ["66048"], ["512"]));

        Assert.Equal(AdminErrorCodes.SelfAction, bitOff.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task With_self_changes_off_the_primary_group_of_your_own_account_is_still_refused()
    {
        var session = await SignInAsync();

        var primaryGroup = await EditAsync(session, Self, false, new AdminAttributeEdit("primaryGroupID", ["513"], ["512"]));
        var title = await EditAsync(session, Self, false, new AdminAttributeEdit("title", [], ["Owner"]));

        Assert.Equal(AdminErrorCodes.SelfAction, primaryGroup.ErrorCode);
        Assert.True(title.Success, title.ErrorMessage);
    }

    [Fact]
    public async Task Changes_that_could_lock_you_out_of_your_own_account_need_your_confirmation()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        var session = await SignInAsync();
        var tab = await TabAsync(session, Self);
        var never = tab.State with { LogonHours = new string('0', 42) };

        var hours = await ChangeAsync(session, Self, tab.State, never);
        var expiry = await EditAsync(session, Self, false, new AdminAttributeEdit("accountExpires", [], ["1"]));
        var workstations = await EditAsync(session, Self, false, new AdminAttributeEdit("userWorkstations", [], ["WS-JORDAN"]));
        Assert.Empty(Modifies());
        var confirmed = await SendAsync(AdminAccountOperations.Change, new AdminAccountChangeRequest(session, Id(Self), tab.State, never, ConfirmSelfLockout: true));

        Assert.Equal(AdminErrorCodes.SelfLockoutUnconfirmed, hours.ErrorCode);
        Assert.Contains("logon hours", hours.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(AdminErrorCodes.SelfLockoutUnconfirmed, expiry.ErrorCode);
        Assert.Contains("expire", expiry.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.SelfLockoutUnconfirmed, workstations.ErrorCode);
        Assert.True(confirmed.Success, confirmed.ErrorMessage);
        Assert.Single(Modifies());
        var audit = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7602);
        Assert.Contains("logon hours deny every hour", audit.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_change_to_your_own_account_that_only_partly_applies_is_still_recorded_with_what_you_confirmed()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", long.MaxValue.ToString(CultureInfo.InvariantCulture));
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Self)).State;
        _directory.NextPermissionsOutcome = AdminChangeOutcome.AccessDenied;

        var response = await SendAsync(AdminAccountOperations.Change,
            new AdminAccountChangeRequest(session, Id(Self), seen, seen with { Workstations = ["WS-JORDAN"], CannotChangePassword = true }, ConfirmSelfLockout: true));

        Assert.Equal(AdminErrorCodes.PartiallyApplied, response.ErrorCode);
        Assert.Equal("WS-JORDAN", Value(Self, "userWorkstations"));
        var audit = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7602);
        Assert.Contains("only partly applied", audit.Message, StringComparison.Ordinal);
        Assert.Contains("log on to limited to some computers", audit.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task You_cant_give_your_own_account_a_name_SHIP_wont_sign_in()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        var session = await SignInAsync();
        var sam = Value(Self, "sAMAccountName")!;

        var edited = await EditAsync(session, Self, true, new AdminAttributeEdit("sAMAccountName", [sam], ["jordan$"]));
        var renamed = await SendAsync(AdminLifecycleOperations.Rename,
            new AdminRenameRequest(session, Id(Self), FakeDirectory.JordanAsTarget.Summary.DisplayName, SamAccountName: "jordan$"));
        var fine = await EditAsync(session, Self, true, new AdminAttributeEdit("sAMAccountName", [sam], ["jordan.l"]));

        Assert.Equal(AdminErrorCodes.SelfAction, edited.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, renamed.ErrorCode);
        Assert.Contains("couldn't sign in again", renamed.ErrorMessage, StringComparison.Ordinal);
        Assert.True(fine.Success, fine.ErrorMessage);
        Assert.Single(Modifies());
    }

    private string InDays(int days) => _time.GetUtcNow().AddDays(days).ToFileTime().ToString(CultureInfo.InvariantCulture);

    [Fact]
    public async Task Turning_on_cannot_change_password_for_yourself_needs_proof_your_password_wont_expire()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Self)).State;
        var cannot = seen with { CannotChangePassword = true };

        var unknown = await ChangeAsync(session, Self, seen, cannot);
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", InDays(-1));
        var expired = await ChangeAsync(session, Self, seen, cannot);
        // Expiring tomorrow isn't proof: once it does, Jordan couldn't change it.
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", InDays(1));
        var tomorrow = await ChangeAsync(session, Self, seen, cannot);
        // Later than a date can hold is still a date: only AD's own "never" counts.
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", "2650467744000000001");
        var later = await ChangeAsync(session, Self, seen, cannot);
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", "0");
        var zero = await ChangeAsync(session, Self, seen, cannot);

        Assert.Equal(AdminErrorCodes.SelfAction, unknown.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, expired.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, tomorrow.ErrorCode);
        Assert.Contains("Password never expires", tomorrow.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.SelfAction, later.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, zero.ErrorCode);
        Assert.Empty(_directory.CannotChangePassword);
    }

    [Fact]
    public async Task Turning_on_cannot_change_password_for_yourself_is_allowed_when_the_directory_says_your_password_never_expires()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", long.MaxValue.ToString(CultureInfo.InvariantCulture));
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Self)).State;

        var response = await ChangeAsync(session, Self, seen, seen with { CannotChangePassword = true });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Contains(Self, _directory.CannotChangePassword);
    }

    [Fact]
    public async Task The_directorys_never_isnt_proof_when_the_same_change_turns_off_what_made_it_never()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        // AD says never because a smart card is required (or the password never expires), whatever the policy.
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", long.MaxValue.ToString(CultureInfo.InvariantCulture));
        Set(Self, "userAccountControl", (0x200 | 0x40000).ToString(CultureInfo.InvariantCulture));
        var session = await SignInAsync();
        var smartCard = (await TabAsync(session, Self)).State;

        var offSmartCard = await ChangeAsync(session, Self, smartCard,
            smartCard with { CannotChangePassword = true, Options = smartCard.Options with { SmartCardRequired = false } });
        Set(Self, "userAccountControl", (0x200 | 0x10000).ToString(CultureInfo.InvariantCulture));
        var neverExpires = (await TabAsync(session, Self)).State;
        var offNeverExpires = await ChangeAsync(session, Self, neverExpires,
            neverExpires with { CannotChangePassword = true, Options = neverExpires.Options with { PasswordNeverExpires = false } });

        Assert.Equal(AdminErrorCodes.SelfAction, offSmartCard.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, offNeverExpires.ErrorCode);
        Assert.Empty(Modifies());
        Assert.Empty(_directory.CannotChangePassword);
    }

    [Fact]
    public async Task Turning_on_cannot_change_password_for_yourself_with_password_never_expires_in_the_same_change_is_allowed()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        Set(Self, "msDS-UserPasswordExpiryTimeComputed", InDays(30));
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Self)).State;

        var response = await ChangeAsync(session, Self, seen,
            seen with { CannotChangePassword = true, Options = seen.Options with { PasswordNeverExpires = true } });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Contains(Self, _directory.CannotChangePassword);
        // "Password never expires" is written first, so the deny never stands without it.
        var calls = _directory.AdminCalls;
        Assert.True(calls.FindIndex(call => call.StartsWith($"modify {Self} userAccountControl", StringComparison.Ordinal)) is var modify and >= 0 &&
                    modify < calls.FindIndex(call => call.StartsWith($"permissions {Self} cannot change password on", StringComparison.Ordinal)),
            string.Join("; ", calls));
    }

    [Fact]
    public async Task Turning_off_password_never_expires_for_yourself_is_refused_while_you_may_not_change_it()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        Set(Self, "userAccountControl", (0x200 | 0x10000).ToString(CultureInfo.InvariantCulture));
        _directory.CannotChangePassword.Add(Self);
        var session = await SignInAsync();
        var tab = await TabAsync(session, Self);

        var accountTab = await ChangeAsync(session, Self, tab.State, tab.State with { Options = tab.State.Options with { PasswordNeverExpires = false } });
        var attributes = await EditAsync(session, Self, true, new AdminAttributeEdit("userAccountControl", ["66048"], ["512"]));
        _directory.CannotChangePassword.Remove(Self);
        var allowed = await EditAsync(session, Self, true, new AdminAttributeEdit("userAccountControl", ["66048"], ["512"]));

        Assert.Equal(AdminErrorCodes.SelfAction, accountTab.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, attributes.ErrorCode);
        Assert.True(allowed.Success, allowed.ErrorMessage);
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task Renaming_your_own_account_in_all_attributes_checks_the_name_is_free_and_reads_back_as_you()
    {
        Set(Ann, "userPrincipalName", "boss@example.test");
        var session = await SignInAsync();
        var sam = Value(Self, "sAMAccountName")!;

        // boss@example.test is Ann's sign-in name, so "boss" would sign in as her (and S4U wouldn't find Jordan).
        var taken = await EditAsync(session, Self, true, new AdminAttributeEdit("sAMAccountName", [sam], ["boss"]));
        var renamed = await EditAsync(session, Self, true, new AdminAttributeEdit("sAMAccountName", [sam], ["jordan.l"]));

        Assert.Equal(AdminLifecycleErrorCodes.NameTaken, taken.ErrorCode);
        Assert.True(renamed.Success, renamed.ErrorMessage);
        Assert.Equal("jordan.l", renamed.PayloadAs<AdminAttributeSheet>()!.Attributes.Single(row => row.Name == "sAMAccountName").Values.Single().Text);
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task Your_own_account_is_recognized_by_its_objectGUID_when_you_cant_read_your_own_SID()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        _policy["Admin:AllowProtectedAccounts"] = "false";
        Set(Self, "adminCount", "1");
        // Jordan can't read his own objectSid, so reading himself as himself fails as it does in AD; the session's lookup (with
        // the broker's rights, by <SID=...>) still says which object he is.
        _directory.Object(Self).Values.Remove("objectSid");
        _directory.SidUnreadable.Add(Self);
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Self });
        var session = await SignInAsync();

        var title = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Self), [new AdminAttributeEdit("title", [], ["Owner"])]));
        var disable = await EditAsync(session, Self, true, new AdminAttributeEdit("userAccountControl", ["512"], ["514"]));

        Assert.True(title.Success, title.ErrorMessage);
        Assert.Equal("Owner", Value(Self, "title"));
        Assert.Equal(AdminErrorCodes.SelfAction, disable.ErrorCode);
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task Resetting_your_own_password_with_must_change_is_refused_while_you_cant_change_it()
    {
        _directory.CannotChangePassword.Add(Self);
        var session = await SignInAsync();
        Task<BrokerResponse> ResetAsync(bool mustChange) =>
            SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(session, Id(Self), "Sup3r-Secret-Pass!", mustChange, Unlock: false));

        var denied = await ResetAsync(mustChange: true);
        _directory.CannotChangePassword.Remove(Self);
        _directory.PermissionsUnreadable.Add(Self);
        var unreadable = await ResetAsync(mustChange: true);
        var withoutMustChange = await ResetAsync(mustChange: false);

        _directory.PermissionsUnreadable.Remove(Self);
        _directory.PermissionsUnsupported = true;
        var unsupported = await ResetAsync(mustChange: true);
        _directory.PermissionsUnsupported = false;

        Assert.Equal(AdminErrorCodes.SelfAction, denied.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, unreadable.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, unsupported.ErrorCode);
        Assert.True(withoutMustChange.Success, withoutMustChange.ErrorMessage);
        Assert.Single(_directory.AdminCalls, call => call.StartsWith("reset", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Two_saves_that_together_would_lock_you_out_dont_both_pass_on_the_old_state()
    {
        _policy["Admin:AllowSelfChanges"] = "true";
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Self)).State;
        Task<BrokerResponse>? other = null;
        // While the first save writes "must change", a second one turning on "cannot change" starts from the same state.
        _directory.BeforeNextModify = () => other = ChangeAsync(session, Self, seen, seen with { CannotChangePassword = true });

        var mustChange = await ChangeAsync(session, Self, seen, seen with { MustChangePassword = true });
        var cannotChange = await other!;

        Assert.True(mustChange.Success, mustChange.ErrorMessage);
        Assert.Equal(AdminErrorCodes.ConflictingOptions, cannotChange.ErrorCode);
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("permissions", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Options_that_make_an_account_easier_to_attack_are_logged_as_a_warning()
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { NoPreauthRequired = true, ReversibleEncryption = true } });

        Assert.True(response.Success, response.ErrorMessage);
        var warning = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7401);
        Assert.Contains("do not require Kerberos preauthentication on", warning.Message, StringComparison.Ordinal);
        Assert.Contains("store password using reversible encryption on", warning.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_policy_hides_and_locks_attributes_and_ad_permissions_still_apply()
    {
        _policy["Admin:HiddenAttributes:0"] = "logonHours";
        _policy["Admin:ReadOnlyAttributes:0"] = "userWorkstations";
        _directory.Object(Ann).DenyWrite.Add("accountExpires");
        _directory.PermissionsUnreadable.Add(Ann);
        Set(Ann, "logonHours", WorkdayHours);
        var session = await SignInAsync();

        var tab = await TabAsync(session, Ann);
        var hours = await ChangeAsync(session, Ann, tab.State, tab.State with { LogonHours = "00" + WorkdayHours[2..] });
        var expiry = await ChangeAsync(session, Ann, tab.State, tab.State with { AccountExpires = 0 });

        Assert.Null(tab.State.LogonHours);
        Assert.Equal(["logonHours"], tab.Unread);
        Assert.Equal("Hidden by the broker policy.", tab.Locked[AdminAccountFields.LogonHours]);
        Assert.Equal("Read-only in the broker policy.", tab.Locked[AdminAccountFields.Workstations]);
        Assert.Equal("Active Directory doesn't let you change it.", tab.Locked[AdminAccountFields.AccountExpires]);
        Assert.Null(tab.State.CannotChangePassword);
        Assert.True(tab.Locked.ContainsKey(AdminAccountFields.CannotChangePassword));
        Assert.Equal(AdminErrorCodes.NotEditable, hours.ErrorCode);
        Assert.Equal(AdminErrorCodes.NotEditable, expiry.ErrorCode);
        Assert.DoesNotContain("logonHours", _directory.RequestedAttributes);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Only_users_have_account_and_organization_tabs_and_direct_ldap_mode_has_neither()
    {
        var session = await SignInAsync();

        var computer = await SendAsync(AdminAccountOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.WorkstationId)));
        var computerOrganization = await SendAsync(AdminAccountOperations.GetOrganization, new AdminObjectRequest(session, Id(FakeDirectory.WorkstationId)));
        var critical = await TabAsync(session, FakeDirectory.Krbtgt.Summary.Id);
        _directory.ObjectsAvailable = false;
        var unavailable = await SendAsync(AdminAccountOperations.Get, new AdminObjectRequest(session, Id(Ann)));
        var organization = await SendAsync(AdminAccountOperations.GetOrganization, new AdminObjectRequest(session, Id(Ann)));

        Assert.Equal(AdminErrorCodes.WrongKind, computer.ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, computerOrganization.ErrorCode);
        Assert.NotNull(critical.EditingNote);
        Assert.Equal(AdminErrorCodes.ObjectsUnavailable, unavailable.ErrorCode);
        Assert.Equal(AdminErrorCodes.ObjectsUnavailable, organization.ErrorCode);
    }

    [Fact]
    public async Task The_organization_tab_shows_the_fields_the_manager_and_the_direct_reports()
    {
        var session = await SignInAsync();

        var ann = await OkAsync<AdminOrganizationTab>(AdminAccountOperations.GetOrganization, new AdminObjectRequest(session, Id(Ann)));
        var bob = await OkAsync<AdminOrganizationTab>(AdminAccountOperations.GetOrganization, new AdminObjectRequest(session, Id(Bob)));

        Assert.Equal(["Bob Locked"], ann.DirectReports.Select(report => report.Name));
        Assert.False(ann.DirectReportsTruncated);
        Assert.Empty(bob.DirectReports);
        var manager = bob.Fields.Single(field => field.Name == "manager");
        Assert.Equal(Ann, manager.Values.Single().Link);
        Assert.True(manager.IsWritable);
        Assert.Equal("Building 2", bob.Fields.Single(field => field.Name == "physicalDeliveryOfficeName").Values.Single().Text);
        Assert.Equal(AdminOrganizationTabs.ShownOnlyReason, bob.Fields.Single(field => field.Name == "co").ReadOnlyReason);
        Assert.DoesNotContain(bob.Fields, field => field.Name is "description" or "userAccountControl");
        Assert.Equal("title", bob.Fields[0].Name);
    }

    [Fact]
    public async Task Organization_changes_take_organization_attributes_only_and_pick_managers_by_guid()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Bob),
        [
            new AdminAttributeEdit("title", ["Support Engineer"], ["Support Lead"]),
            new AdminAttributeEdit("manager", [FakeDirectory.Ann.DistinguishedName], [Id(FakeDirectory.JordanAsTarget.Summary.Id)]),
            new AdminAttributeEdit("otherTelephone", [], ["+1 555 0199"]),
        ]));
        var description = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Bob), [new AdminAttributeEdit("description", [], ["x"])]));
        var country = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Bob), [new AdminAttributeEdit("c", [], ["NL"])]));
        var managerByDn = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Ann),
            [new AdminAttributeEdit("manager", [], [FakeDirectory.JordanAsTarget.DistinguishedName])]));

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal("Support Lead", Value(Bob, "title"));
        Assert.Equal(FakeDirectory.JordanAsTarget.DistinguishedName, Value(Bob, "manager"));
        Assert.Equal(FakeDirectory.JordanAsTarget.Summary.Id, response.PayloadAs<AdminOrganizationTab>()!.Fields.Single(field => field.Name == "manager").Values.Single().Link);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, description.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, country.ErrorCode);
        Assert.Equal(AdminErrorCodes.InvalidValue, managerByDn.ErrorCode);
        Assert.Single(Modifies());
        var done = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7101);
        Assert.Contains("title, manager, otherTelephone", done.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("Support Lead", done.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Organization_edits_work_with_the_attribute_editor_off_but_follow_read_only_attributes()
    {
        _policy["Admin:AllowAttributeEditing"] = "false";
        _policy["Admin:ReadOnlyAttributes:0"] = "department";
        var session = await SignInAsync();

        var title = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Bob), [new AdminAttributeEdit("title", ["Support Engineer"], ["Support Lead"])]));
        var department = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(Bob), [new AdminAttributeEdit("department", [], ["Support"])]));

        Assert.True(title.Success, title.ErrorMessage);
        Assert.Equal(AdminErrorCodes.NotEditable, department.ErrorCode);
    }

    [Fact]
    public async Task The_reset_dialog_gets_the_fine_grained_policy_that_applies_or_the_domains_rules()
    {
        _directory.Add("2001", "ann.example", "ann@personal.example");
        var session = await SignInAsync();

        var dana = await OkAsync<AdminPasswordRules>(AdminAccountOperations.PasswordRules, new AdminUserRequest(session, Id(FakeDirectory.ProtectedDana.Summary.Id)));
        var ann = await OkAsync<AdminPasswordRules>(AdminAccountOperations.PasswordRules, new AdminUserRequest(session, Id(Ann)));
        _mailer.IsConfigured = false;
        var noMail = await OkAsync<AdminPasswordRules>(AdminAccountOperations.PasswordRules, new AdminUserRequest(session, Id(Ann)));
        _directory.ObjectsAvailable = false;
        var direct = await OkAsync<AdminPasswordRules>(AdminAccountOperations.PasswordRules, new AdminUserRequest(session, Id(FakeDirectory.ProtectedDana.Summary.Id)));

        Assert.Equal(new PasswordPolicy(16, true, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(30)), dana.Policy);
        Assert.Equal("Admins", dana.FineGrainedPolicy);
        Assert.Null(dana.NotifyAddress);
        Assert.Equal(FakeDirectory.Policy, ann.Policy);
        Assert.Null(ann.FineGrainedPolicy);
        Assert.Equal("a***@personal.example", ann.NotifyAddress);
        Assert.Null(noMail.NotifyAddress);
        Assert.Equal(FakeDirectory.Policy, direct.Policy);
    }

    [Fact]
    public async Task A_fine_grained_policy_the_admin_cant_read_falls_back_to_the_domains_rules_with_a_note()
    {
        _directory.Object(FakeDirectory.AdminsPasswordPolicyId).Values.Remove("msDS-MinimumPasswordLength");
        var session = await SignInAsync();

        var dana = await OkAsync<AdminPasswordRules>(AdminAccountOperations.PasswordRules, new AdminUserRequest(session, Id(FakeDirectory.ProtectedDana.Summary.Id)));

        Assert.Equal(FakeDirectory.Policy, dana.Policy);
        Assert.True(dana.FineGrainedPolicyUnreadable);
    }

    [Theory]
    [InlineData("denied")]
    [InlineData("unreadable")]
    [InlineData("error")]
    public async Task Must_change_at_next_sign_in_is_refused_for_a_user_who_cant_or_might_not_be_allowed_to_change_it(string permissions)
    {
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        // Denied, or permissions SHIP can't read: either way the user might be unable to sign in at all.
        (permissions switch { "denied" => _directory.CannotChangePassword, "unreadable" => _directory.PermissionsUnreadable, _ => _directory.PermissionsReadThrows }).Add(Ann);

        var reset = await SendAsync(AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(session, Id(Ann), "Brand-New-Passw0rd", MustChangeAtNextSignIn: true, Unlock: false));
        var tab = await ChangeAsync(session, Ann, seen, seen with { MustChangePassword = true });
        var plain = await SendAsync(AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(session, Id(Ann), "Brand-New-Passw0rd", MustChangeAtNextSignIn: false, Unlock: false));

        Assert.Equal(AdminErrorCodes.MustChangeNotPossible, reset.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7002 && record.Message.Contains("must change at next sign-in", StringComparison.Ordinal));
        Assert.Equal(AdminErrorCodes.ConflictingOptions, tab.ErrorCode);

        Assert.True(plain.Success, plain.ErrorMessage);
        Assert.Single(_directory.ResetPasswords);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Password_never_expires_isnt_turned_off_when_a_pending_must_change_cant_be_read_and_may_not_be_possible()
    {
        // SHIP can't read Ann's pwdLastSet (Active Directory's permissions hide it from the admin).
        _directory.Object(Ann).Values.Remove("pwdLastSet");
        Set(Ann, "userAccountControl", (0x200 | 0x10000).ToString(CultureInfo.InvariantCulture));
        _directory.PermissionsUnreadable.Add(Ann);
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { Options = seen.Options with { PasswordNeverExpires = false } });

        Assert.Equal(AdminErrorCodes.ConflictingOptions, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task A_reset_can_notify_the_users_recovery_email_without_the_password()
    {
        _directory.Add("2001", "ann.example", "ann@personal.example");
        var session = await SignInAsync();

        var response = await SendAsync(AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(session, Id(Ann), "Brand-New-Passw0rd", MustChangeAtNextSignIn: true, Unlock: false, Notify: true));
        var mail = await _mailer.NextAsync();

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal("ann@personal.example", mail.To);
        Assert.Contains("Jordan Langley", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains("choose your own", mail.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("Brand-New-Passw0rd", mail.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("Brand-New-Passw0rd", mail.HtmlBody, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7001 && record.Message.Contains("notify the user", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_notice_that_cant_be_sent_never_stops_the_reset()
    {
        var session = await SignInAsync();

        // Bob has no recovery email.
        var response = await SendAsync(AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(session, Id(Bob), "Brand-New-Passw0rd", MustChangeAtNextSignIn: false, Unlock: true, Notify: true));

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7405 && record.Message.Contains("bob.locked", StringComparison.Ordinal));
    }

    [Fact]
    public void Cannot_change_password_denies_everyone_and_self_first_and_clearing_it_allows_them_after_the_explicit_denies()
    {
        var other = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 1111));
        var oldAllow = Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Everyone);
        var wider = Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x130, ChangePasswordRights.ChangePassword, ChangePasswordRights.Self);
        var inherited = Entry(ChangePasswordRights.AccessAllowedObject, ChangePasswordRights.InheritedAce, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Everyone);
        var owner = Sid(1, 5, 32, 544);
        var descriptor = Descriptor(owner, other, oldAllow, wider, inherited);

        var denied = ChangePasswordRights.Apply(descriptor, deny: true);
        var allowed = ChangePasswordRights.Apply(denied, deny: false);

        Assert.False(ChangePasswordRights.IsDenied(descriptor));
        Assert.True(ChangePasswordRights.IsDenied(denied));
        Assert.False(ChangePasswordRights.IsDenied(allowed));
        var deniedEntries = ChangePasswordRights.Read(denied).Dacl;
        Assert.Equal([ChangePasswordRights.AccessDeniedObject, ChangePasswordRights.AccessDeniedObject], deniedEntries.Take(2).Select(entry => entry.Type));
        Assert.All(deniedEntries.Take(2), entry => Assert.True(entry.IsChangePassword));
        Assert.Equal([other, wider, inherited], deniedEntries.Skip(2).Select(entry => entry.Raw));
        var allowedEntries = ChangePasswordRights.Read(allowed).Dacl;
        Assert.Equal(other, allowedEntries[0].Raw);
        Assert.Equal([ChangePasswordRights.AccessAllowedObject, ChangePasswordRights.AccessAllowedObject], allowedEntries.Skip(1).Take(2).Select(entry => entry.Type));
        Assert.Equal([wider, inherited], allowedEntries.Skip(3).Select(entry => entry.Raw));
        Assert.Equal(owner, ChangePasswordRights.Read(allowed).Owner);
    }

    [Theory]
    [InlineData(ChangePasswordRights.AccessDeniedObject, ChangePasswordRights.InheritedAce, 0x100, true, 0)]
    [InlineData(ChangePasswordRights.AccessDeniedObject, 0, 0x130, true, 0)]
    [InlineData(ChangePasswordRights.AccessDeniedObject, 0, 0x100, false, 0)]
    [InlineData(ChangePasswordRights.AccessDenied, 0, 0x100, false, 0)]
    [InlineData(ChangePasswordRights.AccessDenied, 0, 0xF01FF, false, 0)]
    [InlineData(ChangePasswordRights.AccessDenied, 0, 0x10000000, false, 0)]
    [InlineData(ChangePasswordRights.AccessDeniedObject, 0, 0x100, true, 11)]
    public async Task Cannot_change_password_isnt_cleared_when_a_deny_SHIP_doesnt_remove_would_stay(byte type, byte flags, int mask, bool changePasswordOnly, uint wellKnown)
    {
        // Denied by an inherited entry, by Ann's own entry for more rights than this one (all extended rights when there's no
        // object type, full control), or for Authenticated Users: SHIP's allow wouldn't change what the tab reads, so must
        // change at next logon would be set on an account that still can't change its password.
        var trustee = wellKnown == 0 ? ChangePasswordRights.Everyone : Sid(1, 5, wellKnown);
        var deny = Entry(type, flags, mask, changePasswordOnly ? ChangePasswordRights.ChangePassword : null, trustee);
        _directory.Descriptors[Ann] = Descriptor(Sid(1, 5, 32, 544), deny);
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { CannotChangePassword = false, MustChangePassword = true });

        Assert.True(seen.CannotChangePassword);
        Assert.Equal(AdminErrorCodes.ValueRejected, response.ErrorCode);
        Assert.Contains("ADUC", response.ErrorMessage, StringComparison.Ordinal);
        Assert.True(ChangePasswordRights.IsDenied(_directory.Descriptors[Ann]));
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Cannot_change_password_is_written_on_a_fresh_read_and_written_again_when_someone_writes_over_it()
    {
        // Another admin's tool writes back the DACL it read before SHIP's change (with an entry of its own added), once.
        var original = Descriptor(Sid(1, 5, 32, 544), Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Self));
        var theirs = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 1111));
        var stale = Descriptor(Sid(1, 5, 32, 544), theirs, Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Self));
        _directory.Descriptors[Ann] = original;
        var overwrites = 0;
        _directory.AfterPermissionsWrite = written => overwrites++ == 0 ? stale : written;
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { CannotChangePassword = true });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(2, _directory.PermissionsWrites);
        Assert.True(ChangePasswordRights.IsDenied(_directory.Descriptors[Ann]));
        Assert.Contains(ChangePasswordRights.Read(_directory.Descriptors[Ann]).Dacl, entry => entry.Raw.AsSpan().SequenceEqual(theirs));
    }

    [Fact]
    public async Task Cannot_change_password_reports_a_conflict_when_its_write_keeps_being_undone()
    {
        _directory.Descriptors[Ann] = Descriptor(Sid(1, 5, 32, 544), Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Self));
        var original = _directory.Descriptors[Ann];
        _directory.AfterPermissionsWrite = _ => original;
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { CannotChangePassword = true });

        Assert.False(response.Success);
        Assert.Equal(DaclWrite.MaxAttempts, _directory.PermissionsWrites);
        Assert.False(ChangePasswordRights.IsDenied(_directory.Descriptors[Ann]));
    }

    [Fact]
    public void Clearing_deletion_protection_leaves_entries_that_only_protect_whats_below()
    {
        const int deleteBoth = 0x10000 | 0x40;
        var owner = Sid(1, 5, 32, 544);
        var forChildren = Entry(ChangePasswordRights.AccessDenied, 0x08 | 0x02, deleteBoth, null, ChangePasswordRights.Everyone);
        var own = Entry(ChangePasswordRights.AccessDenied, 0, deleteBoth | 0x20, null, ChangePasswordRights.Everyone);
        var inherited = Entry(ChangePasswordRights.AccessDenied, ChangePasswordRights.InheritedAce, deleteBoth, null, ChangePasswordRights.Everyone);

        // "This object's descendants only" protects what's below, not the object.
        var childrenOnly = Descriptor(owner, forChildren);
        Assert.False(DeletionProtection.IsProtected(childrenOnly));
        Assert.Null(DeletionProtection.Clear(childrenOnly, out var stillProtected));
        Assert.False(stillProtected);

        var both = Descriptor(owner, own, forChildren);
        Assert.True(DeletionProtection.IsProtected(both));
        var cleared = DeletionProtection.Clear(both, out stillProtected)!;
        Assert.False(stillProtected);
        Assert.False(DeletionProtection.IsProtected(cleared));
        var left = ChangePasswordRights.Read(cleared).Dacl;
        Assert.Equal([0x20, deleteBoth], left.Select(entry => entry.Mask));
        Assert.Equal(forChildren, left[1].Raw);

        Assert.NotNull(DeletionProtection.Clear(Descriptor(owner, own, inherited), out stillProtected));
        Assert.True(stillProtected);
    }

    [Fact]
    public void Clearing_an_objects_protection_keeps_what_its_entry_passes_on_to_whats_below()
    {
        const int deleteBoth = 0x10000 | 0x40;
        var both = Entry(ChangePasswordRights.AccessDenied, 0x02, deleteBoth, null, ChangePasswordRights.Everyone);

        var cleared = DeletionProtection.Clear(Descriptor(Sid(1, 5, 32, 544), both), out var stillProtected)!;

        Assert.False(stillProtected);
        Assert.False(DeletionProtection.IsProtected(cleared));
        var left = Assert.Single(ChangePasswordRights.Read(cleared).Dacl);
        Assert.Equal(0x02 | ChangePasswordRights.InheritOnly, left.Flags);
        Assert.Equal(deleteBoth, left.Mask);
    }

    [Fact]
    public void Deletion_protection_split_across_two_entries_still_counts()
    {
        var owner = Sid(1, 5, 32, 544);
        var deleteOnly = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, ChangePasswordRights.Everyone);
        var treeOnly = Entry(ChangePasswordRights.AccessDenied, 0, 0x40, null, ChangePasswordRights.Everyone);
        var inheritedDelete = Entry(ChangePasswordRights.AccessDenied, ChangePasswordRights.InheritedAce, 0x10000, null, ChangePasswordRights.Everyone);
        var inheritedTree = Entry(ChangePasswordRights.AccessDenied, ChangePasswordRights.InheritedAce, 0x40, null, ChangePasswordRights.Everyone);

        Assert.True(DeletionProtection.IsProtected(Descriptor(owner, deleteOnly, treeOnly)));
        Assert.False(DeletionProtection.IsProtected(Descriptor(owner, deleteOnly)));
        var cleared = DeletionProtection.Clear(Descriptor(owner, deleteOnly, treeOnly), out var stillProtected)!;
        Assert.False(stillProtected);
        Assert.Empty(ChangePasswordRights.Read(cleared).Dacl);

        // The object's own pair goes, but an inherited pair keeps protecting it.
        DeletionProtection.Clear(Descriptor(owner, deleteOnly, treeOnly, inheritedDelete, inheritedTree), out stillProtected);
        Assert.True(stillProtected);
    }

    [Fact]
    public async Task A_deny_for_the_user_or_one_of_their_groups_or_no_allow_at_all_reads_as_cannot_change_password()
    {
        var annSid = SidText(_directory.Object(Ann).Text("objectSid")!);
        var allowSelf = Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Self);
        var denyAnn = Entry(ChangePasswordRights.AccessDeniedObject, 0, 0x100, ChangePasswordRights.ChangePassword, annSid);
        var unrelated = Entry(ChangePasswordRights.AccessAllowed, 0, 0x10000, null, Sid(1, 5, 32, 544));
        var session = await SignInAsync();

        _directory.Descriptors[Ann] = Descriptor(Sid(1, 5, 32, 544), denyAnn, allowSelf);
        var deniedToAnn = (await TabAsync(session, Ann)).State;
        _directory.Descriptors[Ann] = Descriptor(Sid(1, 5, 32, 544), unrelated);
        var nothingAllows = (await TabAsync(session, Ann)).State;
        _directory.TokenGroups[Ann] = ["S-1-5-21-100-200-300-5555"];
        _directory.Descriptors[Ann] = Descriptor(Sid(1, 5, 32, 544),
            Entry(ChangePasswordRights.AccessDeniedObject, 0, 0x100, ChangePasswordRights.ChangePassword, Sid(1, 5, 21, 100, 200, 300, 5555)), allowSelf);
        var deniedToHerGroup = (await TabAsync(session, Ann)).State;
        _directory.Descriptors[Ann] = Descriptor(Sid(1, 5, 32, 544), allowSelf);
        var allowed = (await TabAsync(session, Ann)).State;

        Assert.True(deniedToAnn.CannotChangePassword);
        Assert.True(nothingAllows.CannotChangePassword);
        Assert.True(deniedToHerGroup.CannotChangePassword);
        Assert.False(allowed.CannotChangePassword);
    }

    [Fact]
    public async Task Cannot_change_password_isnt_turned_on_over_a_must_change_SHIP_cant_see()
    {
        // SHIP can't read Ann's pwdLastSet (Active Directory's permissions hide it from the admin).
        _directory.Object(Ann).Values.Remove("pwdLastSet");
        var session = await SignInAsync();
        var seen = (await TabAsync(session, Ann)).State;

        var response = await ChangeAsync(session, Ann, seen, seen with { CannotChangePassword = true });

        Assert.Equal(AdminErrorCodes.ConflictingOptions, response.ErrorCode);
        Assert.DoesNotContain(Ann, _directory.CannotChangePassword);
    }

    [Fact]
    public async Task The_attribute_editor_doesnt_start_a_must_change_for_a_user_who_cant_change_the_password()
    {
        Set(Ann, "userAccountControl", "66048");
        Set(Ann, "pwdLastSet", "0");
        _directory.CannotChangePassword.Add(Ann);
        var session = await SignInAsync();
        AdminAttributeChangeRequest Expiring() => new(session, Id(Ann), [new AdminAttributeEdit("userAccountControl", ["66048"], ["512"])]);

        var refused = await SendAsync(AdminObjectOperations.ChangeAttributes, Expiring());
        _directory.CannotChangePassword.Remove(Ann);
        var allowed = await SendAsync(AdminObjectOperations.ChangeAttributes, Expiring());

        Assert.Equal(AdminErrorCodes.ConflictingOptions, refused.ErrorCode);
        Assert.True(allowed.Success, allowed.ErrorMessage);
        Assert.Equal("512", Value(Ann, "userAccountControl"));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("00")]
    [InlineData("+0")]
    public async Task The_attribute_editor_judges_pwdlastset_as_it_will_be_written(string zero)
    {
        Set(Ann, "userAccountControl", "512");
        Set(Ann, "pwdLastSet", "133000000000000000");
        _directory.CannotChangePassword.Add(Ann);
        var session = await SignInAsync();

        var refused = await SendAsync(AdminObjectOperations.ChangeAttributes,
            new AdminAttributeChangeRequest(session, Id(Ann), [new AdminAttributeEdit("pwdLastSet", ["133000000000000000"], [zero])]));

        Assert.Equal(AdminErrorCodes.ConflictingOptions, refused.ErrorCode);
        Assert.Equal("133000000000000000", Value(Ann, "pwdLastSet"));
    }

    [Fact]
    public void A_default_user_dacl_allows_changing_the_password_and_aducs_deny_pair_stops_it()
    {
        // The User-Change-Password right as the schema names it, written out rather than taken from the code under test:
        // (OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD) and (OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;PS).
        var right = new Guid("ab721a53-1e2f-11d0-9819-00aa0040529b");
        var owner = Sid(1, 5, 32, 544);
        var everyoneAllow = Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, right, Sid(1, 1, 0));
        var selfAllow = Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, right, Sid(1, 5, 10));
        var everyoneDeny = Entry(ChangePasswordRights.AccessDeniedObject, 0, 0x100, right, Sid(1, 1, 0));
        var selfDeny = Entry(ChangePasswordRights.AccessDeniedObject, 0, 0x100, right, Sid(1, 5, 10));

        var byDefault = Descriptor(owner, everyoneAllow, selfAllow);
        var aduc = Descriptor(owner, selfDeny, everyoneDeny, everyoneAllow, selfAllow);

        Assert.False(ChangePasswordRights.IsDenied(byDefault));
        Assert.True(ChangePasswordRights.IsDenied(aduc));
        Assert.False(ChangePasswordRights.IsDenied(ChangePasswordRights.Change(aduc, deny: false)!));
        Assert.True(ChangePasswordRights.IsDenied(ChangePasswordRights.Change(byDefault, deny: true)!));
    }

    [Fact]
    public async Task Two_permission_changes_to_one_object_take_turns_so_neither_undoes_the_other()
    {
        var owner = Sid(1, 5, 32, 544);
        var target = Guid.NewGuid();
        var store = Descriptor(owner);
        var first = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 1111));
        var second = Entry(ChangePasswordRights.AccessDenied, 0, 0x10000, null, Sid(1, 5, 21, 1, 2, 3, 2222));
        byte[] With(byte[] descriptor, byte[] entry)
        {
            var (control, ownerSid, group, sacl, dacl) = ChangePasswordRights.Read(descriptor);
            return ChangePasswordRights.Write(control, ownerSid, group, sacl, [.. dacl, ChangePasswordRights.Read(Descriptor(owner, entry)).Dacl[0]]);
        }

        using var secondDone = new ManualResetEventSlim();
        using var firstWriting = new ManualResetEventSlim();
        // The first change writes only once the second has finished, or after a second: without turns, the second reads the
        // DACL before the first's write lands and the first then writes back a copy without the second's entry.
        var one = Task.Run(() => DaclWrite.Apply(target, () => store, descriptor => DaclEdit.To(With(descriptor, first)), updated =>
        {
            firstWriting.Set();
            secondDone.Wait(TimeSpan.FromSeconds(1));
            store = updated;
        }, AdminChangeOutcome.NotFound), TestContext.Current.CancellationToken);
        firstWriting.Wait(TestContext.Current.CancellationToken);
        var two = Task.Run(() =>
        {
            var outcome = DaclWrite.Apply(target, () => store, descriptor => DaclEdit.To(With(descriptor, second)), updated => store = updated, AdminChangeOutcome.NotFound);
            secondDone.Set();
            return outcome;
        }, TestContext.Current.CancellationToken);

        Assert.Equal([AdminChangeOutcome.Done, AdminChangeOutcome.Done], await Task.WhenAll(one, two));
        Assert.Equal(2, ChangePasswordRights.Read(store).Dacl.Count);
    }

    [Fact]
    public void Changing_cannot_change_password_leaves_entries_passed_on_to_whats_below()
    {
        var owner = Sid(1, 5, 32, 544);
        var belowOnly = Entry(ChangePasswordRights.AccessDeniedObject, 0x02 | ChangePasswordRights.InheritOnly, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Everyone);
        var hereAndBelow = Entry(ChangePasswordRights.AccessAllowedObject, 0x02, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Self);

        var denied = ChangePasswordRights.Apply(Descriptor(owner, belowOnly, hereAndBelow), deny: true);

        var raws = ChangePasswordRights.Read(denied).Dacl.Select(entry => entry.Raw).ToList();
        Assert.Contains(raws, raw => raw.AsSpan().SequenceEqual(belowOnly));
        Assert.Contains(raws, raw => raw.AsSpan().SequenceEqual(hereAndBelow));
        // Turning it on still denies the account itself.
        Assert.True(ChangePasswordRights.IsDenied(denied));
    }

    /// <summary>A SID in its binary form, from its S-1-... text.</summary>
    private static byte[] SidText(string sid)
    {
        var parts = sid.Split('-');
        return Sid(byte.Parse(parts[1], CultureInfo.InvariantCulture), byte.Parse(parts[2], CultureInfo.InvariantCulture),
            [.. parts.Skip(3).Select(part => uint.Parse(part, CultureInfo.InvariantCulture))]);
    }

    [Theory]
    [InlineData(0x7FFFFFFCu)]
    [InlineData(0x80000000u)]
    [InlineData(4u)]
    public void A_security_descriptor_pointing_outside_itself_is_refused_as_malformed(uint daclOffset)
    {
        var descriptor = Descriptor(Sid(1, 5, 32, 544), Entry(ChangePasswordRights.AccessAllowedObject, 0, 0x100, ChangePasswordRights.ChangePassword, ChangePasswordRights.Self));
        BinaryPrimitives.WriteUInt32LittleEndian(descriptor.AsSpan(16), daclOffset);

        Assert.Throws<FormatException>(() => ChangePasswordRights.IsDenied(descriptor));
        Assert.Throws<FormatException>(() => ChangePasswordRights.Apply(descriptor, deny: true));
    }

    [Fact]
    public void Logon_hours_are_a_utc_week_and_shift_into_the_admins_time_zone()
    {
        var hours = AccountRestrictions.Hours(WorkdayHours);
        var local = AccountRestrictions.Shift(hours, -5);

        Assert.Equal(WorkdayHours, AccountRestrictions.LogonHours(hours));
        // Bit 0 of byte 0 is Sunday 00:00 UTC; the first allowed hour here is Sunday 08:00 UTC, which is 03:00 at UTC-5.
        Assert.Equal(8, Array.IndexOf(hours, true));
        Assert.Equal(3, Array.IndexOf(local, true));
        Assert.Equal(hours, AccountRestrictions.Shift(local, 5));
        Assert.Null(AccountRestrictions.LogonHours(AccountRestrictions.Hours(null)));
    }

    private static byte[] Sid(byte revision, byte authority, params uint[] subAuthorities)
    {
        var bytes = new byte[8 + (4 * subAuthorities.Length)];
        bytes[0] = revision;
        bytes[1] = (byte)subAuthorities.Length;
        bytes[7] = authority;
        for (var i = 0; i < subAuthorities.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8 + (4 * i)), subAuthorities[i]);
        }

        return bytes;
    }

    private static byte[] Entry(byte type, byte flags, int mask, Guid? objectType, byte[] sid)
    {
        var isObject = type is ChangePasswordRights.AccessAllowedObject or ChangePasswordRights.AccessDeniedObject;
        Assert.True(isObject || objectType is null);
        var bytes = new byte[8 + (isObject ? 4 + (objectType is null ? 0 : 16) : 0) + sid.Length];
        bytes[0] = type;
        bytes[1] = flags;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2), (ushort)bytes.Length);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(4), mask);
        var offset = 8;
        if (isObject)
        {
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(8), objectType is null ? 0 : ChangePasswordRights.ObjectTypePresent);
            offset = 12;
            if (objectType is { } guid)
            {
                guid.TryWriteBytes(bytes.AsSpan(12));
                offset = 28;
            }
        }

        sid.CopyTo(bytes, offset);
        return bytes;
    }

    /// <summary>A self-relative security descriptor with an owner and a DACL of <paramref name="entries"/>.</summary>
    private static byte[] Descriptor(byte[] owner, params byte[][] entries)
    {
        var aclLength = 8 + entries.Sum(entry => entry.Length);
        var bytes = new byte[20 + owner.Length + aclLength];
        bytes[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2), 0x8004);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), 20);
        owner.CopyTo(bytes, 20);
        var acl = 20 + owner.Length;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(16), (uint)acl);
        bytes[acl] = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(acl + 2), (ushort)aclLength);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(acl + 4), (ushort)entries.Length);
        var offset = acl + 8;
        foreach (var entry in entries)
        {
            entry.CopyTo(bytes, offset);
            offset += entry.Length;
        }

        return bytes;
    }
}
