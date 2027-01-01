using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminSecretTests
{
    private const string LapsPassword = "V3ry-Secret-Laps!";
    private const string RecoveryPassword = "111111-222222-333333-444444-555555-666666-777777-888888";

    private static readonly string[] SecretAttributes =
        ["msLAPS-Password", "msLAPS-EncryptedPassword", "ms-Mcs-AdmPwd", "msFVE-RecoveryPassword"];

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private static readonly Guid Workstation = FakeDirectory.WorkstationId;

    private DateTimeOffset Now => _time.GetUtcNow();

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);

    // Showing a secret asks every time by default, so each reveal after the first needs a confirm of its own.
    // A proof is known by its time, and the fake clock doesn't move by itself.
    private async Task ConfirmAsync(SessionRequest session)
    {
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.True((await SendAsync(AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: FakeDirectory.Password, Record: true))).Success);
    }

    private static AdminObjectRequest On(SessionRequest session, Guid computer) => new(session, computer.ToString("D"));

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private bool SecretsRequested() => _directory.RequestedAttributes.Intersect(SecretAttributes, StringComparer.OrdinalIgnoreCase).Any();

    private void AssertNoSecretLogged(string secret) =>
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(secret, StringComparison.Ordinal));

    [Fact]
    public async Task The_laps_status_shows_expiry_without_reading_the_password()
    {
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now.AddDays(-2), Now.AddDays(28));
        var session = await SignInAsync();

        var status = await OkAsync<AdminLapsStatus>(AdminSecretOperations.Laps, On(session, Workstation));

        Assert.True(status.WindowsLaps);
        Assert.False(status.LegacyLaps);
        Assert.Equal(Now.AddDays(28), status.WindowsLapsExpires);
        Assert.Equal(AdminRevealState.Allowed, status.Reveal);
        Assert.True(status.CanExpire);
        Assert.Equal(Now.AddMinutes(5), status.RecentSignInUntil);
        Assert.False(SecretsRequested());
        Assert.Equal(AdminErrorCodes.WrongKind, (await SendAsync(AdminSecretOperations.Laps, On(session, FakeDirectory.StaffGroupId))).ErrorCode);
    }

    [Fact]
    public async Task A_windows_laps_password_is_shown_as_the_admin_and_the_reveal_is_audited_without_the_password()
    {
        _directory.SetWindowsLaps(Workstation, "LocalAdmin", LapsPassword, Now.AddDays(-2), Now.AddDays(28));
        var session = await SignInAsync();

        var shown = await OkAsync<AdminLapsPassword>(AdminSecretOperations.RevealLaps, On(session, Workstation));

        Assert.Equal(new AdminLapsPassword(Workstation, AdminLapsSource.WindowsLaps, "LocalAdmin", LapsPassword, Now.AddDays(-2), Now.AddDays(28)), shown);
        Assert.DoesNotContain(LapsPassword, shown.ToString(), StringComparison.Ordinal);
        var audit = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7300);
        Assert.Contains("jordan.langley", audit.Message, StringComparison.Ordinal);
        Assert.Contains("WS-ANN$", audit.Message, StringComparison.Ordinal);
        AssertNoSecretLogged(LapsPassword);
    }

    [Fact]
    public async Task An_encrypted_password_is_decrypted_as_the_admin_or_refused_with_how_to_get_it()
    {
        _directory.SetEncryptedLaps(Workstation, "Administrator", LapsPassword, Now.AddDays(-1), Now.AddDays(29));
        var session = await SignInAsync();

        var shown = await OkAsync<AdminLapsPassword>(AdminSecretOperations.RevealLaps, On(session, Workstation));
        _directory.LapsDecryptionAllowed = false;
        await ConfirmAsync(session);
        var refused = await SendAsync(AdminSecretOperations.RevealLaps, On(session, Workstation));

        Assert.Equal(AdminLapsSource.WindowsLapsEncrypted, shown.Source);
        Assert.Equal(LapsPassword, shown.Password);
        Assert.Equal("Administrator", shown.Account);
        Assert.Equal(2, _directory.AdminCalls.Count(call => call == "decrypt LAPS by jordan.langley"));
        Assert.Equal(AdminSecretErrorCodes.Encrypted, refused.ErrorCode);
        Assert.Contains("Get-LapsADPassword -Identity WS-ANN -AsPlainText", refused.ErrorMessage, StringComparison.Ordinal);
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7300);
    }

    [Fact]
    public async Task Legacy_laps_is_shown_when_windows_laps_has_nothing_readable()
    {
        _directory.SetLegacyLaps(Workstation, LapsPassword, Now.AddDays(10));
        var session = await SignInAsync();

        var shown = await OkAsync<AdminLapsPassword>(AdminSecretOperations.RevealLaps, On(session, Workstation));
        var status = await OkAsync<AdminLapsStatus>(AdminSecretOperations.Laps, On(session, Workstation));

        Assert.Equal(new AdminLapsPassword(Workstation, AdminLapsSource.Legacy, null, LapsPassword, null, Now.AddDays(10)), shown);
        Assert.True(status.LegacyLaps);
        Assert.False(status.WindowsLaps);
    }

    [Theory]
    [InlineData("""{"n":"Administrator","p":"one","p":"two"}""")]
    [InlineData("""{"n":"Administrator","p":"secret"} trailing""")]
    [InlineData("""{"n":"Administrator","p":""}""")]
    [InlineData("""["Administrator","secret"]""")]
    public async Task A_stored_value_that_is_not_what_windows_writes_is_never_shown(string json)
    {
        _directory.SetEncryptedLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30), json);
        var session = await SignInAsync();

        var response = await SendAsync(AdminSecretOperations.RevealLaps, On(session, Workstation));

        Assert.Equal(BrokerErrorCodes.BrokerError, response.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7305);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 7300);
    }

    [Fact]
    public async Task Nothing_stored_or_not_readable_looks_the_same_and_nothing_is_audited_as_shown()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminSecretOperations.RevealLaps, On(session, Workstation));

        Assert.Equal(AdminSecretErrorCodes.NotStored, response.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7303);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 7300);
    }

    [Fact]
    public async Task Under_every_time_each_reveal_asks_even_right_after_the_last_one()
    {
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30));
        var key = _directory.AddBitLockerKey(Workstation, Guid.NewGuid(), Now, RecoveryPassword);
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(6));
        var bitLocker = new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), key.ToString("D"));

        foreach (var (operation, payload) in new (string, object)[] { (AdminSecretOperations.RevealLaps, On(session, Workstation)), (AdminSecretOperations.RevealBitLocker, bitLocker) })
        {
            await ConfirmAsync(session);
            Assert.True((await SendAsync(operation, payload)).Success);
            // The status reads in between use nothing up, and the next reveal, a second later, asks again.
            Assert.True((await SendAsync(AdminSecretOperations.Laps, On(session, Workstation))).Success);
            Assert.True((await SendAsync(AdminSecretOperations.BitLockerKeys, On(session, Workstation))).Success);
            _time.Advance(TimeSpan.FromSeconds(1));
            Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await SendAsync(AdminSecretOperations.RevealLaps, On(session, Workstation))).ErrorCode);
            Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await SendAsync(AdminSecretOperations.RevealBitLocker, bitLocker)).ErrorCode);
            _time.Advance(TimeSpan.FromSeconds(1));
        }
    }

    [Fact]
    public async Task Showing_needs_a_sign_in_as_recent_as_the_reveal_setting_and_nothing_secret_is_read_before()
    {
        _policy["Admin:RevealMaxSignInAge"] = "00:05:00";
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30));
        var key = _directory.AddBitLockerKey(Workstation, Guid.NewGuid(), Now, RecoveryPassword);
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(6));

        var laps = await SendAsync(AdminSecretOperations.RevealLaps, On(session, Workstation));
        var bitLocker = await SendAsync(AdminSecretOperations.RevealBitLocker, new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), key.ToString("D")));
        var status = await OkAsync<AdminLapsStatus>(AdminSecretOperations.Laps, On(session, Workstation));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, laps.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, bitLocker.ErrorCode);
        Assert.True(status.RecentSignInUntil < Now);
        Assert.False(SecretsRequested());
    }

    [Fact]
    public async Task The_policy_can_turn_showing_off_and_the_pages_say_so()
    {
        _policy["Admin:AllowLapsReveal"] = "false";
        _policy["Admin:AllowBitLockerReveal"] = "false";
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30));
        var key = _directory.AddBitLockerKey(Workstation, Guid.NewGuid(), Now, RecoveryPassword);
        var session = await SignInAsync();

        var laps = await SendAsync(AdminSecretOperations.RevealLaps, On(session, Workstation));
        var bitLocker = await SendAsync(AdminSecretOperations.RevealBitLocker, new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), key.ToString("D")));
        var status = await OkAsync<AdminLapsStatus>(AdminSecretOperations.Laps, On(session, Workstation));
        var keys = await OkAsync<AdminBitLockerKeyList>(AdminSecretOperations.BitLockerKeys, On(session, Workstation));

        Assert.Equal(AdminSecretErrorCodes.RevealDisabled, laps.ErrorCode);
        Assert.Equal(AdminSecretErrorCodes.RevealDisabled, bitLocker.ErrorCode);
        Assert.Equal(AdminRevealState.TurnedOff, status.Reveal);
        Assert.True(status.CanExpire);
        Assert.Equal(AdminRevealState.TurnedOff, Assert.Single(keys.Keys).Reveal);
        Assert.False(SecretsRequested());
    }

    [Fact]
    public async Task Domain_controllers_secrets_are_never_shown_or_expired()
    {
        _directory.SetWindowsLaps(FakeDirectory.DomainControllerId, "Administrator", LapsPassword, Now, Now.AddDays(30));
        var key = _directory.AddBitLockerKey(FakeDirectory.DomainControllerId, Guid.NewGuid(), Now, RecoveryPassword);
        var session = await SignInAsync();

        var laps = await SendAsync(AdminSecretOperations.RevealLaps, On(session, FakeDirectory.DomainControllerId));
        var expire = await SendAsync(AdminSecretOperations.ExpireLaps, On(session, FakeDirectory.DomainControllerId));
        var bitLocker = await SendAsync(AdminSecretOperations.RevealBitLocker,
            new AdminBitLockerKeyRequest(session, FakeDirectory.DomainControllerId.ToString("D"), key.ToString("D")));
        var status = await OkAsync<AdminLapsStatus>(AdminSecretOperations.Laps, On(session, FakeDirectory.DomainControllerId));

        Assert.Equal(AdminErrorCodes.ProtectedAccount, laps.ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, expire.ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, bitLocker.ErrorCode);
        Assert.Equal(AdminRevealState.Critical, status.Reveal);
        Assert.False(status.CanExpire);
        Assert.False(SecretsRequested());
        Assert.Null(_directory.LastModifications);
    }

    [Fact]
    public async Task Expire_now_swaps_the_exact_expiry_read_for_now_in_one_change_and_is_audited()
    {
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now.AddDays(-2), Now.AddDays(28));
        _directory.SetLegacyLaps(Workstation, "legacy-secret", Now.AddDays(5));
        var session = await SignInAsync();

        var status = await OkAsync<AdminLapsStatus>(AdminSecretOperations.ExpireLaps, On(session, Workstation));

        Assert.Equal(Now, status.WindowsLapsExpires);
        Assert.Equal(Now, status.LegacyLapsExpires);
        Assert.Collection(_directory.LastModifications!,
            change => Assert.Equal(("msLAPS-PasswordExpirationTime", 1, 1), (change.Name, change.Remove.Count, change.Add.Count)),
            change => Assert.Equal(("ms-Mcs-AdmPwdExpirationTime", 1, 1), (change.Name, change.Remove.Count, change.Add.Count)));
        Assert.Contains("Windows LAPS and legacy LAPS", Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7302).Message, StringComparison.Ordinal);
        Assert.False(SecretsRequested());
    }

    [Fact]
    public async Task Expire_now_needs_laps_and_the_admins_own_permission()
    {
        var session = await SignInAsync();
        var unmanaged = await SendAsync(AdminSecretOperations.ExpireLaps, On(session, Workstation));
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30));
        _directory.Object(Workstation).DenyWrite.Add("msLAPS-PasswordExpirationTime");

        var denied = await SendAsync(AdminSecretOperations.ExpireLaps, On(session, Workstation));

        Assert.Equal(AdminSecretErrorCodes.NotManaged, unmanaged.ErrorCode);
        Assert.Equal(AdminErrorCodes.AccessDenied, denied.ErrorCode);
        Assert.Equal(Now.AddDays(30).ToFileTime().ToString(System.Globalization.CultureInfo.InvariantCulture), _directory.Object(Workstation).Text("msLAPS-PasswordExpirationTime"));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 7302);
    }

    [Fact]
    public async Task Expire_now_checks_the_computer_again_before_retrying_a_conflict()
    {
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30));
        var session = await SignInAsync();
        // Promoted to a domain controller between SHIP's read and its write, which conflicts.
        _directory.BeforeNextModify = () => _directory.Object(Workstation).Values["userAccountControl"] = ["8192"];
        _directory.NextModifyOutcome = AdminChangeOutcome.Conflict;

        var refused = await SendAsync(AdminSecretOperations.ExpireLaps, On(session, Workstation));

        Assert.Equal(AdminErrorCodes.ProtectedAccount, refused.ErrorCode);
        Assert.Single(_directory.AdminCalls, call => call.StartsWith("modify", StringComparison.Ordinal));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 7302);
    }

    [Fact]
    public async Task A_computers_recovery_keys_are_listed_newest_first_without_their_passwords()
    {
        var older = Guid.Parse("1a2b3c4d-0000-0000-0000-000000000001");
        var newer = Guid.Parse("5e6f7a8b-0000-0000-0000-000000000002");
        _directory.AddBitLockerKey(Workstation, older, new DateTimeOffset(2025, 3, 1, 9, 0, 0, TimeSpan.FromHours(-6)), RecoveryPassword);
        _directory.AddBitLockerKey(Workstation, newer, new DateTimeOffset(2026, 6, 1, 9, 0, 0, TimeSpan.FromHours(2)), RecoveryPassword);
        _directory.AddBitLockerKey(FakeDirectory.DomainControllerId, Guid.NewGuid(), Now, RecoveryPassword);
        var session = await SignInAsync();

        var list = await OkAsync<AdminBitLockerKeyList>(AdminSecretOperations.BitLockerKeys, On(session, Workstation));

        Assert.Equal([newer, older], list.Keys.Select(key => key.KeyId));
        Assert.Equal(new DateTimeOffset(2026, 6, 1, 9, 0, 0, TimeSpan.FromHours(2)), list.Keys[0].Added);
        Assert.All(list.Keys, key => Assert.Equal((Workstation, "WS-ANN", AdminRevealState.Allowed), (key.Computer, key.ComputerName, key.Reveal)));
        Assert.False(list.Truncated);
        Assert.False(SecretsRequested());
    }

    [Fact]
    public async Task A_recovery_key_is_shown_only_for_the_computer_it_is_stored_under()
    {
        var keyId = Guid.Parse("1a2b3c4d-1111-2222-3333-444455556666");
        var key = _directory.AddBitLockerKey(Workstation, keyId, Now, RecoveryPassword);
        var onDc = _directory.AddBitLockerKey(FakeDirectory.DomainControllerId, Guid.NewGuid(), Now, RecoveryPassword);
        var session = await SignInAsync();

        var elsewhere = await SendAsync(AdminSecretOperations.RevealBitLocker, new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), onDc.ToString("D")));
        await ConfirmAsync(session);
        var notAKey = await SendAsync(AdminSecretOperations.RevealBitLocker, new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), FakeDirectory.StaffGroupId.ToString("D")));
        Assert.False(SecretsRequested());
        await ConfirmAsync(session);
        var shown = await OkAsync<AdminBitLockerPassword>(AdminSecretOperations.RevealBitLocker, new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), key.ToString("D")));

        Assert.Equal(AdminErrorCodes.NotFound, elsewhere.ErrorCode);
        Assert.Equal(AdminErrorCodes.NotFound, notAKey.ErrorCode);
        Assert.Equal(new AdminBitLockerPassword(Workstation, key, keyId, RecoveryPassword), shown);
        Assert.Contains(keyId.ToString("D"), Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7301).Message, StringComparison.OrdinalIgnoreCase);
        AssertNoSecretLogged(RecoveryPassword);
        Assert.Equal(BrokerErrorCodes.InvalidRequest,
            (await SendAsync(AdminSecretOperations.RevealBitLocker, new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), "CN=key"))).ErrorCode);
    }

    [Theory]
    [InlineData("1a2b3c4d")]
    [InlineData(" {1A2B3C4D-1111-2222-3333-444455556666} ")]
    public async Task Keys_are_found_anywhere_by_the_start_of_their_key_id(string query)
    {
        var keyId = Guid.Parse("1a2b3c4d-1111-2222-3333-444455556666");
        _directory.AddBitLockerKey(Workstation, keyId, Now, RecoveryPassword);
        _directory.AddBitLockerKey(FakeDirectory.DomainControllerId, Guid.Parse("99999999-1111-2222-3333-444455556666"), Now, RecoveryPassword);
        var session = await SignInAsync();

        var found = await OkAsync<AdminBitLockerKeyList>(AdminSecretOperations.FindBitLocker, new AdminBitLockerSearchRequest(session, query));

        var key = Assert.Single(found.Keys);
        Assert.Equal((keyId, Workstation, "WS-ANN", AdminRevealState.Allowed), (key.KeyId, key.Computer, key.ComputerName, key.Reveal));
        Assert.StartsWith("(&(objectClass=msFVE-RecoveryInformation)(name=*{1A2B3C4D", _directory.ObjectSearches[0].LdapFilter, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7306);
        Assert.False(SecretsRequested());
    }

    [Fact]
    public async Task Found_keys_on_domain_controllers_are_listed_but_not_offered()
    {
        _directory.AddBitLockerKey(FakeDirectory.DomainControllerId, Guid.Parse("99999999-1111-2222-3333-444455556666"), Now, RecoveryPassword);
        var session = await SignInAsync();

        var found = await OkAsync<AdminBitLockerKeyList>(AdminSecretOperations.FindBitLocker, new AdminBitLockerSearchRequest(session, "99999999"));

        Assert.Equal(AdminRevealState.Critical, Assert.Single(found.Keys).Reveal);
    }

    [Theory]
    [InlineData("1a2b3c4")]
    [InlineData("1a2b3c4g")]
    [InlineData("*")]
    [InlineData("1a2b3c4d*")]
    [InlineData("")]
    public async Task Key_id_searches_take_eight_hex_characters_or_a_whole_id(string query)
    {
        var session = await SignInAsync();

        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminSecretOperations.FindBitLocker, new AdminBitLockerSearchRequest(session, query))).ErrorCode);
        Assert.Empty(_directory.ObjectSearches);
    }

    [Fact]
    public async Task Nothing_is_offered_to_non_admins_or_in_direct_ldap_mode()
    {
        var key = _directory.AddBitLockerKey(Workstation, Guid.NewGuid(), Now, RecoveryPassword);
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30));
        var session = await SignInAsync();
        var requests = new (string Operation, object Payload)[]
        {
            (AdminSecretOperations.Laps, On(session, Workstation)),
            (AdminSecretOperations.RevealLaps, On(session, Workstation)),
            (AdminSecretOperations.ExpireLaps, On(session, Workstation)),
            (AdminSecretOperations.BitLockerKeys, On(session, Workstation)),
            (AdminSecretOperations.RevealBitLocker, new AdminBitLockerKeyRequest(session, Workstation.ToString("D"), key.ToString("D"))),
            (AdminSecretOperations.FindBitLocker, new AdminBitLockerSearchRequest(session, "1a2b3c4d")),
        };

        _directory.ObjectsAvailable = false;
        foreach (var (operation, payload) in requests)
        {
            Assert.Equal(AdminErrorCodes.ObjectsUnavailable, (await SendAsync(operation, payload)).ErrorCode);
        }

        _directory.ObjectsAvailable = true;
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        foreach (var (operation, payload) in requests)
        {
            Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(operation, payload)).ErrorCode);
        }

        Assert.Empty(_directory.RequestedAttributes);
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("decrypt", StringComparison.Ordinal) || call.StartsWith("modify", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Hidden_attributes_are_not_read_for_reveals_either()
    {
        _policy["Admin:HiddenAttributes:0"] = "msLAPS-Password";
        _directory.SetWindowsLaps(Workstation, "Administrator", LapsPassword, Now, Now.AddDays(30));
        var session = await SignInAsync();

        var response = await SendAsync(AdminSecretOperations.RevealLaps, On(session, Workstation));

        Assert.Equal(AdminSecretErrorCodes.NotStored, response.ErrorCode);
        Assert.DoesNotContain("msLAPS-Password", _directory.RequestedAttributes);
    }
}
