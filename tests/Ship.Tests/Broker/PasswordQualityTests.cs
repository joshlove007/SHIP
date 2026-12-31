using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Tests.Broker;

public sealed class PasswordQualityTests : IDisposable
{
    private const string Good = "Quiet-Rivers-Glow-7x";
    private const string Banned = "C0nt0s0-Rocks-99";
    private const string Breached = "Breached-Pass-77";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakePwnedPasswords _pwned = new FakePwnedPasswords().Add(Breached, 42).Add("password", 9_000_000);
    private readonly TempDirectory _files = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["PasswordRules:MinimumLength"] = "12",
        ["PasswordRules:RejectAccountNames"] = "true",
        ["PasswordRules:BannedWords:0"] = "Contoso",
        ["PasswordRules:BreachCheck"] = "Online",
    };

    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services =>
    {
        services.AddSingleton<IPwnedPasswordsRange>(_pwned);
        services.AddSingleton<IBrokerMailer>(_mailer);
    });

    public void Dispose() => _files.Dispose();

    private Task<BrokerResponse> SendAsync(string operation, object? payload) => Broker.SendAsync(_time, operation, payload);

    private Task<BrokerResponse> ChangeAsync(string next, string username = "jordan.langley", string current = FakeDirectory.Password) =>
        SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest(username, current, next));

    private static IReadOnlyList<string> Codes(BrokerResponse response) =>
        [.. response.PayloadAs<PasswordQualityReport>()!.Problems.Select(problem => problem.Code)];

    private IEnumerable<int> EventIds() => _logs.GetSnapshot().Select(record => record.Id.Id);

    [Fact]
    public void The_settings_section_says_these_rules_hold_only_in_SHIP()
    {
        var description = typeof(Ship.Broker.Core.PasswordQuality.PasswordRulesPolicy)
            .GetCustomAttributes(typeof(Ship.Broker.Core.Settings.SettingsSectionAttribute), inherit: false)
            .Cast<Ship.Broker.Core.Settings.SettingsSectionAttribute>().Single().Description;

        Assert.StartsWith("Enforced only in SHIP", description, StringComparison.Ordinal);
        Assert.Contains("by default just a warning", description, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_password_is_judged_only_after_the_current_one_is_proven()
    {
        var wrongCurrent = await ChangeAsync(Banned, current: "wrong");
        var unknown = await ChangeAsync(Banned, username: "nobody.here");

        Assert.Equal(BrokerErrorCodes.InvalidCredentials, wrongCurrent.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, unknown.ErrorCode);
        Assert.Null(wrongCurrent.Payload);
        Assert.Empty(_pwned.Prefixes);

        var banned = await ChangeAsync(Banned);
        var named = await ChangeAsync("J0rd4n-Is-Here-2026x");
        var shortOne = await ChangeAsync("Ab1-xyz");

        Assert.Equal(PasswordQualityErrorCodes.NotAllowed, banned.ErrorCode);
        Assert.Equal([PasswordProblemCodes.BannedWord], Codes(banned));
        Assert.Equal([PasswordProblemCodes.AccountName], Codes(named));
        Assert.Equal([PasswordProblemCodes.TooShort], Codes(shortOne));
        Assert.Empty(_directory.ChangedPasswords);
        Assert.True((await ChangeAsync(Good)).Success);
    }

    [Fact]
    public async Task With_rules_on_a_password_change_binds_once_and_an_expired_password_is_answered_at_once()
    {
        // On OpenLDAP every bind with an expired password uses up a grace login, so the rules mustn't cost a bind of their own.
        var before = _directory.PasswordChecks;
        var refused = await ChangeAsync(Banned);
        var afterRefused = _directory.PasswordChecks;
        var changed = await ChangeAsync(Good);
        var afterChanged = _directory.PasswordChecks;
        _directory.ExpiredNoChange.Add(FakeDirectory.Jordan.Sid);
        var expired = await ChangeAsync("Another-Quiet-River-8", current: Good);

        Assert.Equal(PasswordQualityErrorCodes.NotAllowed, refused.ErrorCode);
        Assert.Equal(1, afterRefused - before);
        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Equal(1, afterChanged - afterRefused);
        Assert.Equal(BrokerErrorCodes.PasswordExpiredNoChange, expired.ErrorCode);
        Assert.Equal(1, _directory.PasswordChecks - afterChanged);
        Assert.Equal(Good, _directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
    }

    [Fact]
    public async Task Breached_passwords_are_refused_and_only_five_characters_of_the_hash_leave_the_broker()
    {
        var breached = await ChangeAsync(Breached);

        Assert.Equal([PasswordProblemCodes.Breached], Codes(breached));
        Assert.Equal(FakePwnedPasswords.Sha1(Breached)[..5], Assert.Single(_pwned.Prefixes));
        Assert.Empty(_directory.ChangedPasswords);
        var logged = string.Join("\n", _logs.GetSnapshot().Select(record => record.Message));
        Assert.DoesNotContain(Breached, logged, StringComparison.Ordinal);
        Assert.DoesNotContain(FakePwnedPasswords.Sha1(Breached), logged, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(1300, EventIds());
    }

    [Fact]
    public async Task Passwords_seen_fewer_times_than_the_threshold_are_allowed()
    {
        _policy["PasswordRules:BreachThreshold"] = "100";

        Assert.True((await ChangeAsync(Breached)).Success);
    }

    [Theory]
    [InlineData("Allow", true)]
    [InlineData("Refuse", false)]
    public async Task When_the_breach_service_cant_be_reached_the_policy_decides_and_it_is_logged(string whenFails, bool allowed)
    {
        _policy["PasswordRules:WhenBreachCheckFails"] = whenFails;
        _pwned.Unreachable = true;

        var response = await ChangeAsync(Good);

        Assert.Equal(allowed, response.Success);
        if (!allowed)
        {
            Assert.Equal([PasswordProblemCodes.BreachCheckUnavailable], Codes(response));
        }

        Assert.Contains(1302, EventIds());
    }

    [Fact]
    public async Task A_slow_breach_service_counts_as_unreachable_after_the_timeout()
    {
        _policy["PasswordRules:BreachTimeout"] = "00:00:01";
        _policy["PasswordRules:WhenBreachCheckFails"] = "Refuse";
        _pwned.Delay = TimeSpan.FromSeconds(30);

        var response = await ChangeAsync(Good);

        Assert.Equal([PasswordProblemCodes.BreachCheckUnavailable], Codes(response));
    }

    [Fact]
    public async Task Recovery_refuses_a_password_that_breaks_the_rules_and_keeps_the_token_for_another_try()
    {
        _policy["Recovery:Enabled"] = "true";
        _policy["Recovery:AllowedOus:0"] = "CN=Users,DC=example,DC=test";
        Assert.True((await SendAsync(RecoveryOperations.Start, new RecoveryStartRequest("jordan.langley", TestBroker.PortalSession))).Success);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());
        var verified = (await SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest("jordan.langley", code, TestBroker.PortalSession))).PayloadAs<RecoveryVerifyResult>()!;

        var refused = await SendAsync(RecoveryOperations.Reset, new RecoveryResetRequest(verified.ResetToken!, TestBroker.PortalSession, "L@ngl3y-Forever-1"));
        var reset = await SendAsync(RecoveryOperations.Reset, new RecoveryResetRequest(verified.ResetToken!, TestBroker.PortalSession, Good));

        Assert.Equal([PasswordProblemCodes.AccountName], Codes(refused));
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(Good, _directory.ChangedPasswords[FakeDirectory.Jordan.Sid]);
    }

    [Fact]
    public async Task A_change_or_a_recovery_keeps_the_accounts_first_name_and_surname_out_of_the_password_too()
    {
        // Neither name is part of the username or the display name ("Jordan Langley").
        _directory.Names[FakeDirectory.Jordan.Sid] = new PersonNames("Montgomery", "Fairweather");
        _policy["Recovery:Enabled"] = "true";
        _policy["Recovery:AllowedOus:0"] = "CN=Users,DC=example,DC=test";

        var given = await ChangeAsync("M0ntg0mery-Quiet-River-7");
        var surname = await ChangeAsync("Quiet-Fairweather-River-7");
        Assert.True((await SendAsync(RecoveryOperations.Start, new RecoveryStartRequest("jordan.langley", TestBroker.PortalSession))).Success);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());
        var verified = (await SendAsync(RecoveryOperations.Verify, new RecoveryVerifyRequest("jordan.langley", code, TestBroker.PortalSession))).PayloadAs<RecoveryVerifyResult>()!;
        var recovered = await SendAsync(RecoveryOperations.Reset, new RecoveryResetRequest(verified.ResetToken!, TestBroker.PortalSession, "Fairweather-Quiet-Glow-7"));

        Assert.Equal([PasswordProblemCodes.AccountName], Codes(given));
        Assert.Equal([PasswordProblemCodes.AccountName], Codes(surname));
        Assert.Equal([PasswordProblemCodes.AccountName], Codes(recovered));
        Assert.Empty(_directory.ChangedPasswords);
    }

    [Fact]
    public async Task Registration_checks_the_password_against_the_registrants_own_names_before_creating_anything()
    {
        _policy["Registration:Enabled"] = "true";
        _policy["Registration:CreateIn"] = "OU=Registered,DC=example,DC=test";
        _policy["Registration:UpnSuffix"] = "example.test";
        var ann = new RegistrationRequest("Annabel", null, "Smith", "ann@personal.example", "(555) 123-4567", "1 Pine St", "Springfield", "IL", "62701", "US", "Anna8el-Was-Here-1");

        var refused = await SendAsync(RegistrationOperations.Register, ann);

        Assert.Equal([PasswordProblemCodes.AccountName], Codes(refused));
        Assert.Empty(_directory.Registered);
        Assert.True((await SendAsync(RegistrationOperations.Register, ann with { Password = Good })).Success);
    }

    [Theory]
    [InlineData("Warn", null, PasswordQualityErrorCodes.Warning)]
    [InlineData("Warn", PasswordProblemCodes.BannedWord, null)]
    [InlineData("Warn", PasswordProblemCodes.BreachCheckUnavailable, PasswordQualityErrorCodes.Warning)]
    [InlineData("Enforce", PasswordProblemCodes.BannedWord, PasswordQualityErrorCodes.NotAllowed)]
    [InlineData("Off", null, null)]
    public async Task Admin_resets_follow_the_policy_for_admins_and_accept_only_what_the_admin_was_shown(string mode, string? accept, string? expected)
    {
        _policy["PasswordRules:AdminResets"] = mode;
        var session = await Broker.SignInAsync(_time);

        var response = await SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(
            session, FakeDirectory.Ann.Summary.Id.ToString("D"), Banned, MustChangeAtNextSignIn: true, Unlock: false, accept is null ? null : [accept]));

        Assert.Equal(expected, response.ErrorCode);
        if (expected is null)
        {
            Assert.Equal(Banned, _directory.ResetPasswords[FakeDirectory.Ann.Summary.Id]);
        }
        else
        {
            Assert.Equal([PasswordProblemCodes.BannedWord], Codes(response));
            Assert.Empty(_directory.ResetPasswords);
        }

        Assert.Equal(mode == "Warn" && accept == PasswordProblemCodes.BannedWord, EventIds().Contains(1303));
    }

    [Theory]
    [InlineData("Warn", false, PasswordQualityErrorCodes.Warning)]
    [InlineData("Warn", true, null)]
    [InlineData("Enforce", true, PasswordQualityErrorCodes.NotAllowed)]
    public async Task New_and_copied_users_get_their_first_password_checked_like_an_admin_reset(string mode, bool accept, string? expected)
    {
        _policy["PasswordRules:AdminResets"] = mode;
        var session = await Broker.SignInAsync(_time);
        var staff = FakeDirectory.StaffOuId.ToString("D");
        IReadOnlyList<string>? accepted = accept ? [PasswordProblemCodes.BannedWord] : null;

        var created = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.User, staff, "Carl New", null,
            User: new AdminNewUser("Carl", null, "New", "Carl New", "carl.new", "example.test", "carl.new", null, Banned, true, false, false, accepted)));
        var copied = await SendAsync(AdminLifecycleOperations.CopyUser, new AdminUserCopyRequest(session, FakeDirectory.Ann.Summary.Id.ToString("D"), staff,
            "Cara Copy", "Cara", null, "Copy", "Cara Copy", "cara.copy", "cara.copy@example.test", Banned, true, false, false, [], [], accepted));

        Assert.Equal(expected, created.ErrorCode);
        Assert.Equal(expected, copied.ErrorCode);
        if (expected is null)
        {
            Assert.Equal(2, _directory.ResetPasswords.Count);
            Assert.Equal(2, EventIds().Count(id => id == 1303));
        }
        else
        {
            Assert.Equal([PasswordProblemCodes.BannedWord], Codes(created));
            Assert.Equal([PasswordProblemCodes.BannedWord], Codes(copied));
            Assert.Empty(_directory.CreateCalls);
        }
    }

    [Fact]
    public async Task The_reset_dialog_gets_SHIPs_rules_with_the_users_own_so_it_generates_passwords_that_meet_them()
    {
        var session = await Broker.SignInAsync(_time);

        var rules = (await SendAsync(AdminAccountOperations.PasswordRules, new AdminUserRequest(session, FakeDirectory.Ann.Summary.Id.ToString("D")))).PayloadAs<AdminPasswordRules>()!;
        var generated = Ship.Core.Passwords.PasswordGenerator.Generate(rules.Policy, "ann.example", "Ann Example");

        Assert.Equal(12, rules.Policy.Quality!.MinimumLength);
        Assert.True((await SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(
            session, FakeDirectory.Ann.Summary.Id.ToString("D"), generated, MustChangeAtNextSignIn: true, Unlock: false))).Success);
    }

    [Fact]
    public async Task Only_admins_hear_about_the_rules_on_an_admin_reset()
    {
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var session = await Broker.SignInAsync(_time);

        var response = await SendAsync(AdminOperations.ResetPassword,
            new AdminPasswordResetRequest(session, FakeDirectory.Ann.Summary.Id.ToString("D"), Breached, MustChangeAtNextSignIn: true, Unlock: false));

        Assert.Equal(AdminErrorCodes.NotAdmin, response.ErrorCode);
        Assert.Empty(_pwned.Prefixes);
    }

    [Fact]
    public async Task The_password_policy_describes_the_rules_but_keeps_the_banned_words()
    {
        var response = await SendAsync(BrokerOperations.GetPasswordPolicy, null);

        var quality = response.PayloadAs<PasswordPolicy>()!.Quality!;
        Assert.Equal(12, quality.MinimumLength);
        Assert.True(quality.ChecksBannedWords && quality.ChecksBreaches && quality.RejectsAccountNames);
        Assert.Equal(PasswordRuleMode.Warn, quality.AdminResets);
        Assert.DoesNotContain("contoso", response.Payload.ToString()!, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("PasswordRules:MaxCharacterRun", "1")]
    [InlineData("PasswordRules:BannedWords:0", "ab")]
    [InlineData("PasswordRules:BreachCheck", "Offline")]
    [InlineData("PasswordRules:OfflineFile", "relative\\pwned.txt")]
    [InlineData("PasswordRules:OfflineFile", "\\\\attacker.example\\share\\pwned.txt")]
    [InlineData("PasswordRules:OfflineFile", "//attacker.example/share/pwned.txt")]
    [InlineData("PasswordRules:OfflineFile", "\\\\?\\UNC\\attacker.example\\share\\pwned.txt")]
    [InlineData("PasswordRules:OfflineFile", "\\\\.\\C:\\HIBP\\pwned.txt")]
    [InlineData("PasswordRules:OfflineFile", "C:pwned.txt")]
    [InlineData("PasswordRules:MinimumStrength", "3")]
    public async Task Unusable_rules_stop_new_passwords_for_everyone_alike_but_not_signing_in(string setting, string value)
    {
        _policy[setting] = value;

        var policy = await SendAsync(BrokerOperations.GetPasswordPolicy, null);
        var known = await ChangeAsync(Good);
        var unknown = await ChangeAsync(Good, username: "nobody.here");
        var checks = _directory.PasswordChecks;
        var signIn = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession));

        Assert.Equal(PasswordQualityErrorCodes.RulesUnavailable, policy.ErrorCode);
        Assert.Equal(PasswordQualityErrorCodes.RulesUnavailable, known.ErrorCode);
        Assert.Equal(PasswordQualityErrorCodes.RulesUnavailable, unknown.ErrorCode);
        Assert.Equal(0, checks);
        Assert.True(signIn.Success);
        Assert.Contains(1301, EventIds());
    }

    [Fact]
    public async Task Without_rules_nothing_changes_and_nothing_is_looked_up()
    {
        _policy.Clear();

        var policy = await SendAsync(BrokerOperations.GetPasswordPolicy, null);

        Assert.Null(policy.PayloadAs<PasswordPolicy>()!.Quality);
        Assert.True((await ChangeAsync("Ann-Was-Here-1")).Success);
        Assert.Empty(_pwned.Prefixes);
    }

    private string SortedFile(params (string Password, long Count)[] breached)
    {
        var random = new Random(7);
        var lines = Enumerable.Range(0, 5000)
            .Select(_ => (Hash: Convert.ToHexString(random.GetItems<byte>(Enumerable.Range(0, 256).Select(b => (byte)b).ToArray(), 20)), Count: (long)random.Next(1, 500)))
            .Concat(breached.Select(entry => (Hash: FakePwnedPasswords.Sha1(entry.Password), entry.Count)))
            .OrderBy(entry => entry.Hash, StringComparer.Ordinal)
            .Select(entry => $"{entry.Hash}:{entry.Count}");
        var path = Path.Combine(_files.Path, "pwnedpasswords.txt");
        File.WriteAllText(path, string.Join("\r\n", lines) + "\r\n", Encoding.ASCII);
        return path;
    }

    [Fact]
    public void The_sorted_hash_file_is_searched_from_start_to_end()
    {
        var path = SortedFile((Breached, 42), ("password", 9_000_000), ("0", 3));
        var all = File.ReadAllLines(path);

        Assert.Equal(42, PwnedPasswordsFile.Find(path, FakePwnedPasswords.Sha1(Breached)));
        Assert.Equal(9_000_000, PwnedPasswordsFile.Find(path, FakePwnedPasswords.Sha1("password")));
        Assert.Equal(long.Parse(all[0].Split(':')[1], System.Globalization.CultureInfo.InvariantCulture), PwnedPasswordsFile.Find(path, all[0].AsSpan(0, 40)));
        Assert.Equal(long.Parse(all[^1].Split(':')[1], System.Globalization.CultureInfo.InvariantCulture), PwnedPasswordsFile.Find(path, all[^1][..40].ToLowerInvariant()));
        Assert.Equal(0, PwnedPasswordsFile.Find(path, FakePwnedPasswords.Sha1(Good)));
        Assert.Equal(0, PwnedPasswordsFile.Find(path, new string('0', 40)));
        Assert.Equal(0, PwnedPasswordsFile.Find(path, new string('F', 40)));
    }

    [Theory]
    [InlineData(@"\\127.0.0.1\pwned$\pwnedpasswords.txt")]
    [InlineData(@"\\?\UNC\127.0.0.1\pwned$\pwnedpasswords.txt")]
    [InlineData(@"\\.\pipe\pwned")]
    public void A_hash_file_off_this_machine_is_refused_before_anything_connects_to_it(string path)
    {
        // A policy.json edited by hand skips the Settings check; the read checks again.
        Assert.Throws<Ship.Broker.Core.Settings.NotLocalPathException>(() => PwnedPasswordsFile.Find(path, FakePwnedPasswords.Sha1(Breached)));
    }

    [Fact]
    public void A_hash_file_or_folder_reached_through_a_junction_is_refused_even_when_it_leads_somewhere_local()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Junctions are a Windows thing.");
        var hash = FakePwnedPasswords.Sha1(Breached);
        var real = Directory.CreateDirectory(Path.Combine(_files.Path, "real")).FullName;
        File.WriteAllText(Path.Combine(real, hash[..5] + ".txt"), $"{hash[5..]}:42\r\n");
        var sorted = Path.Combine(real, "pwnedpasswords.txt");
        File.WriteAllText(sorted, $"{hash}:42\r\n");
        var junction = Path.Combine(_files.Path, "linked");
        Junction(junction, real);
        Assert.Equal(42, PwnedPasswordsFile.Find(real, hash));
        Assert.Equal(42, PwnedPasswordsFile.Find(sorted, hash));

        // The junction as the folder, as a folder along the way, and as the range folder of another prefix file.
        Assert.Throws<Ship.Broker.Core.Settings.NotLocalPathException>(() => PwnedPasswordsFile.Find(junction, hash));
        Assert.Throws<Ship.Broker.Core.Settings.NotLocalPathException>(() => PwnedPasswordsFile.Find(Path.Combine(junction, "pwnedpasswords.txt"), hash));

        // A junction in place of one prefix's file inside an otherwise plain folder.
        var folder = Directory.CreateDirectory(Path.Combine(_files.Path, "range")).FullName;
        Junction(Path.Combine(folder, hash[..5] + ".txt"), real);
        Assert.Throws<Ship.Broker.Core.Settings.NotLocalPathException>(() => PwnedPasswordsFile.Find(folder, hash));
    }

    private static void Junction(string link, string target)
    {
        using var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", link, target])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        mklink.WaitForExit();
        Assert.Equal(0, mklink.ExitCode);
        Assert.True(new DirectoryInfo(link).Attributes.HasFlag(FileAttributes.ReparsePoint));
    }

    [Fact]
    public void A_folder_of_range_files_works_and_NTLM_files_are_refused()
    {
        var hash = FakePwnedPasswords.Sha1(Breached);
        File.WriteAllText(Path.Combine(_files.Path, hash[..5] + ".txt"), $"0000000000000000000000000000000000A:0\r\n{hash[5..]}:42\r\n");
        var ntlm = Path.Combine(_files.Path, "pwnedpasswords_ntlm.txt");
        File.WriteAllText(ntlm, "00000000000000000000000000000000:1\r\n");

        Assert.Equal(42, PwnedPasswordsFile.Find(_files.Path, hash));
        Assert.Throws<FileNotFoundException>(() => PwnedPasswordsFile.Find(_files.Path, FakePwnedPasswords.Sha1(Good)));
        Assert.Contains("NTLM", Assert.Throws<InvalidDataException>(() => PwnedPasswordsFile.Find(ntlm, hash)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_missing_range_file_is_logged_without_the_part_of_the_hash_that_names_it()
    {
        _policy["PasswordRules:BreachCheck"] = "Offline";
        _policy["PasswordRules:OfflineFile"] = _files.Path;

        Assert.True((await ChangeAsync(Good)).Success);

        var logged = string.Join("\n", _logs.GetSnapshot().Select(record => record.Message));
        Assert.Contains(1302, EventIds());
        Assert.Contains("doesn't exist", logged, StringComparison.Ordinal);
        Assert.DoesNotContain(FakePwnedPasswords.Sha1(Good)[..5], logged, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_broker_checks_an_offline_file_and_the_settings_test_shows_it_works()
    {
        _policy["PasswordRules:BreachCheck"] = "Offline";
        _policy["PasswordRules:OfflineFile"] = SortedFile((Breached, 42), ("password", 9_000_000));
        var session = await Broker.SignInAsync(_time);

        var refused = await ChangeAsync(Breached);
        var test = (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, PasswordRulesPolicy.SectionName, BreachCheckTestAction.Key)))
            .PayloadAs<SettingsActionResult>()!;

        Assert.Equal([PasswordProblemCodes.Breached], Codes(refused));
        Assert.Empty(_pwned.Prefixes);
        Assert.True(test.Succeeded, test.Message);
        Assert.Contains("9,000,000", test.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("  \r\n")]
    public async Task An_empty_answer_from_Have_I_Been_Pwned_is_a_failed_check_not_a_clean_one(string answer)
    {
        using var client = new HttpClient(new FixedAnswer(answer));
        var api = new PwnedPasswordsApi(client);

        await Assert.ThrowsAsync<InvalidDataException>(() => api.GetRangeAsync("ABCDE", TestContext.Current.CancellationToken));
    }

    private sealed class FixedAnswer(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(body) });
    }
}
