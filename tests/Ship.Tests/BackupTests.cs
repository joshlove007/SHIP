using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Backup;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Linux;
using Ship.Broker.Linux.Storage;
using Ship.Channel;

namespace Ship.Tests.Backup;

/// <summary>Encrypted backups of a Linux broker's folder, and restoring one.</summary>
public sealed partial class BackupTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("ship-backup-").FullName;
    private readonly RSA _key = RSA.Create(3072);
    private readonly BrokerFolder _folder;
    private readonly Clock _time = new();

    public BackupTests()
    {
        _folder = new BrokerFolder(Path.Combine(_root, "data"));
        _folder.Ensure();
    }

    public void Dispose()
    {
        _key.Dispose();
        Directory.Delete(_root, recursive: true);
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 3, 10, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;

        public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
    }

    private sealed class Monitor(BackupPolicy policy) : IOptionsMonitor<BackupPolicy>
    {
        public BackupPolicy CurrentValue => policy;

        public BackupPolicy Get(string? name) => policy;

        public IDisposable? OnChange(Action<BackupPolicy, string?> listener) => null;
    }

    private void Put(string name, string content)
    {
        var path = _folder.In(name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
    }

    private (Backups Backups, BackupPolicy Policy) Create(int keep = 14)
    {
        var policy = new BackupPolicy { PublicKey = _key.ExportSubjectPublicKeyInfoPem(), Keep = keep };
        return (new Backups(new LinuxBackupSource(_folder), new Monitor(policy), _time, NullLogger<Backups>.Instance), policy);
    }

    private int Restore(string backup, RSA key, out string output, Func<string?>? confirm = null)
    {
        var keyPath = Path.Combine(_root, "private.pem");
        File.WriteAllText(keyPath, key.ExportPkcs8PrivateKeyPem());
        using var text = new StringWriter();
        var code = RestoreCommand.Run(_folder, backup, keyPath, text, text, confirm, () => null);
        output = text.ToString();
        return code;
    }

    [Fact]
    public void A_backup_holds_the_keys_and_state_but_not_the_signing_keys_or_the_pairing()
    {
        foreach (var name in new[] { "policy.json", "ldap.json", "master.key", "authenticator-key.bin", "answer-pepper.bin", "push-ntfy-token.bin", "authenticators/S-1-5-21-1.bin",
            "oidc-keys.json", "oidc/signing.bin", "identity.pfx", "broker.json", "ticket-key.bin", "secure-link-key.bin", "authenticators/leftover.tmp", "activity/1.log" })
        {
            Put(name, name);
        }

        var (backups, _) = Create();
        var (file, problem) = backups.Run("test");

        Assert.Null(problem);
        var contents = BackupArchive.Read(File.ReadAllBytes(file!.Path), _key);
        Assert.Equal(
            ["answer-pepper.bin", "authenticator-key.bin", "authenticators/S-1-5-21-1.bin", "ldap.json", "master.key", "policy.json", "push-ntfy-token.bin"],
            contents.Entries.Select(entry => entry.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain("authenticator-key", Encoding.Latin1.GetString(File.ReadAllBytes(file.Path)), StringComparison.Ordinal);
    }

    [Fact]
    public void Restoring_puts_the_files_back_and_keeps_what_was_there()
    {
        Put("policy.json", "{}");
        Put("authenticator-key.bin", "old");
        Put("authenticators/S-1.bin", "one");
        var (file, _) = Create().Backups.Run("test");
        Put("authenticator-key.bin", "new");
        Put("authenticators/S-2.bin", "made later");
        File.Delete(_folder.In("authenticators/S-1.bin"));

        var refused = Restore(file!.Path, _key, out _, () => "no");
        Assert.Equal((1, "new"), (refused, File.ReadAllText(_folder.In("authenticator-key.bin"))));

        var code = Restore(file.Path, _key, out var output);

        Assert.True(code == 0, output);
        Assert.Equal("old", File.ReadAllText(_folder.In("authenticator-key.bin")));
        Assert.Equal("one", File.ReadAllText(_folder.In("authenticators/S-1.bin")));
        // The authenticator key changed back, so one made under the newer key can't be read.
        Assert.False(File.Exists(_folder.In("authenticators/S-2.bin")));
        var aside = Assert.Single(Directory.GetDirectories(_folder.Path, "before-restore-*"));
        Assert.Equal("new", File.ReadAllText(Path.Combine(aside, "authenticator-key.bin")));
    }

    [Fact]
    public void Files_made_since_the_backup_stay_when_the_keys_are_the_same()
    {
        Put("authenticator-key.bin", "same");
        var (file, _) = Create().Backups.Run("test");
        Put("authenticators/S-2.bin", "made later");

        Assert.Equal(0, Restore(file!.Path, _key, out _));

        Assert.True(File.Exists(_folder.In("authenticators/S-2.bin")));
    }

    [Fact]
    public void A_key_change_only_removes_what_that_key_protects()
    {
        Put("authenticator-key.bin", "old");
        var (file, _) = Create().Backups.Run("test");
        Put("authenticator-key.bin", "new");
        Put("authenticators/S-2.bin", "made later");
        Put("responses/S-2.bin", "made later");
        Put("mail-password.bin", "made later");
        Put("push-ntfy-token.bin", "made later");

        Assert.Equal(0, Restore(file!.Path, _key, out _));

        Assert.False(File.Exists(_folder.In("authenticators/S-2.bin")));
        Assert.True(File.Exists(_folder.In("responses/S-2.bin")));
        Assert.True(File.Exists(_folder.In("mail-password.bin")));
        Assert.True(File.Exists(_folder.In("push-ntfy-token.bin")));
    }

    // The pairing, the signing keys, session and link keys and what's sealed with them (used lists, recovery set-up reminders), the activity log, and names
    // that aren't state: the manifest inside a backup, the lock, a restore's copies and the backups themselves.
    private static readonly string[] LeftOut =
    [
        "broker.json", "identity.pfx", "identity.txt", "oidc-keys.json", "ticket-key.bin", "secure-link-key.bin", "secure-links-used.json",
        "reset-tokens-used.bin", "registration-proofs-used.bin", "recovery-setup.dat", "backup.json", "policy.restored.json", "running.lock",
        "oidc", "activity", "backups",
        // A downloaded release's manifest and signature only ever sit in a staging folder for one update: temporary, and a
        // backup never carries anything downloaded.
        "broker-manifest.json", "broker-manifest.sig",
        // Where an update is and when the broker last connected: they describe this moment, and a restored old update.json
        // could set an updater going on a finished update.
        "update.json", "connected.json",
    ];

    // Read from the source, so a state file added later can't be left out of backups without anyone deciding to.
    [Theory]
    [InlineData("Ship.Broker.Linux")]
    [InlineData("Ship.Broker")]
    public void Every_file_and_folder_a_broker_keeps_is_backed_up_or_left_out_on_purpose(string broker)
    {
        var root = RepositoryRoot();
        var names = new[] { "Ship.Broker.Core", broker }
            .SelectMany(project => Directory.EnumerateFiles(Path.Combine(root, "src", project), "*.cs", SearchOption.AllDirectories))
            .Where(path => !path.Split(Path.DirectorySeparatorChar).Any(part => part is "bin" or "obj"))
            .SelectMany(path => StateName().Matches(File.ReadAllText(path)))
            .Select(match => match.Groups["file"].Success ? match.Groups["file"].Value : match.Groups["folder"].Value)
            .ToHashSet(StringComparer.Ordinal);
        var linux = broker == "Ship.Broker.Linux";
        BackupFolder source = linux ? new LinuxBackupSource(_folder) : new WindowsFolder(_folder.Path, 1);

        // Only the Linux broker has these; the core names them for restores.
        string[] notHere = linux ? [] : ["master.key", "ldap.json"];

        Assert.Contains("offboard.json", names);
        Assert.Contains("authenticators", names);
        Assert.DoesNotContain(names, name => !LeftOut.Contains(name) && !notHere.Contains(name) &&
            source.PathOf(name) is null && source.PathOf(name + "/S-1.bin") is null);
    }

    [GeneratedRegex(@"""(?<file>[A-Za-z0-9_][A-Za-z0-9._-]*\.(json|jsonl|bin|key|pfx|p12|pem|cer|crt|pub|txt|log|db|sqlite|dat|data|state|store|cache|xml|csv|yml|yaml|toml|ini|conf|lock|enc|sig|bak))""|(\bIn\(|\bPath\.Combine\((folder\.Path|BrokerDataDirectory\.Path), )""(?<folder>[A-Za-z0-9_.-]+)""\)")]
    private static partial Regex StateName();

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return directory.FullName;
    }

    [Fact]
    public void A_restore_keeps_the_stronger_confirm_settings_and_says_so()
    {
        Put("policy.json", """
            {
              "Admin": { "Group": "Old Admins", "ConfirmItsYou": false, "ConfirmEveryHours": 24, "ConfirmPasswordResets": "DontAsk", "ConfirmFamily": "EveryTime" },
              "Helpdesk": { "MaxSignInAge": "04:00:00" },
              "Family": { "MaxSignInAge": "02:00:00" },
              "Profile:SaveMaxSignInAge": "08:00:00"
            }
            """);
        var (file, _) = Create().Backups.Run("test");
        Put("policy.json", """
            {
              "Admin": { "Group": "New Admins", "ConfirmEveryHours": 4, "ConfirmPasswordResets": "EveryTime" },
              "Helpdesk": { "MaxSignInAge": "00:10:00" },
              "Family": { "MaxSignInAge": "03:00:00" }
            }
            """);

        var code = Restore(file!.Path, _key, out var output);

        Assert.True(code == 0, output);
        Assert.Contains("choices were kept (Admin, Helpdesk, Profile)", output, StringComparison.Ordinal);
        var policy = BrokerPolicy.Parse(File.ReadAllText(_folder.In("policy.json")));
        var admin = BrokerPolicy.Read<AdminPolicy>(policy, "Admin");
        // The backup's everywhere else, and wherever it asked at least as often.
        Assert.Equal("Old Admins", admin.Group);
        Assert.Equal((true, 4), (admin.ConfirmItsYou, admin.ConfirmEveryHours));
        Assert.Equal(ConfirmChoice.EveryTime, admin.ConfirmPasswordResets);
        Assert.Equal(ConfirmChoice.EveryTime, admin.ConfirmFamily);
        Assert.Equal(TimeSpan.FromMinutes(10), BrokerPolicy.Read<HelpdeskPolicy>(policy, "Helpdesk").MaxSignInAge);
        Assert.Equal(TimeSpan.FromHours(2), BrokerPolicy.Read<FamilyPolicy>(policy, "Family").MaxSignInAge);
        Assert.Equal(new ProfilePolicy().SaveMaxSignInAge, BrokerPolicy.Read<ProfilePolicy>(policy, "Profile").SaveMaxSignInAge);
    }

    [Theory]
    [InlineData("""{ "Admin": { "Group": "Admins", "RequireFreshSignIn": false } }""")]
    [InlineData("""{ "Admin": { "Group": "Admins", "ConfirmItsYou": false } }""")]
    public void A_policy_goes_back_as_it_was_on_a_new_computer(string text)
    {
        Put("policy.json", text);
        var (file, _) = Create().Backups.Run("test");
        File.Delete(_folder.In("policy.json"));

        Assert.Equal(0, Restore(file!.Path, _key, out var output));

        Assert.Equal(text, File.ReadAllText(_folder.In("policy.json")));
        Assert.DoesNotContain("Confirm it's you", output, StringComparison.Ordinal);
    }

    [Fact]
    public void A_policy_with_the_old_switch_name_restores_over_a_stronger_one()
    {
        Put("policy.json", """{ "Admin": { "Group": "Admins", "RequireFreshSignIn": false } }""");
        var (file, _) = Create().Backups.Run("test");
        Put("policy.json", "{}");

        Assert.Equal(0, Restore(file!.Path, _key, out var output));

        // The old name is read by nothing, so there was nothing weaker to keep out.
        Assert.DoesNotContain("choices were kept", output, StringComparison.Ordinal);
        Assert.Contains("RequireFreshSignIn", File.ReadAllText(_folder.In("policy.json")), StringComparison.Ordinal);
    }

    [Fact]
    public void Every_section_with_its_own_age_limit_is_compared_on_restore()
    {
        var withLimits = typeof(AdminPolicy).Assembly.GetTypes()
            .Where(type => type is { IsInterface: false } && type.IsAssignableTo(typeof(IEveryTimeAge)));

        Assert.Equal(
            withLimits.Append(typeof(AdminPolicy)).Select(type => type.Name).Order(StringComparer.Ordinal),
            RestoredPolicy.Sections.Select(section => section.New().GetType().Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_restore_that_fails_partway_puts_back_what_was_there()
    {
        Put("authenticator-key.bin", "old");
        Put("master.key", "old master");
        Put("authenticators/S-1.bin", "old");
        var (file, _) = Create().Backups.Run("test");
        Put("authenticator-key.bin", "new");
        Put("master.key", "new master");
        Put("oidc-keys.json", "{}");
        File.Delete(_folder.In("authenticators/S-1.bin"));
        // A folder where the file belongs: writing it fails after others were written.
        Directory.CreateDirectory(_folder.In("authenticators/S-1.bin"));

        var code = Restore(file!.Path, _key, out var output);

        Assert.Equal(2, code);
        Assert.Contains("stopped partway", output, StringComparison.Ordinal);
        Assert.Equal("new", File.ReadAllText(_folder.In("authenticator-key.bin")));
        Assert.Equal("new master", File.ReadAllText(_folder.In("master.key")));
        Assert.True(File.Exists(_folder.In("oidc-keys.json")));
    }

    [Fact]
    public void Signing_keys_sealed_with_another_master_key_are_moved_aside()
    {
        Put("master.key", "old");
        var (file, _) = Create().Backups.Run("test");
        Put("master.key", "new");
        Put("oidc/key.bin", "sealed with new");
        Put("oidc-keys.json", "{}");

        Assert.Equal(0, Restore(file!.Path, _key, out _));

        Assert.False(Directory.Exists(_folder.In("oidc")));
        Assert.False(File.Exists(_folder.In("oidc-keys.json")));
        Assert.Single(Directory.GetFiles(_folder.Path, "key.bin", SearchOption.AllDirectories));
    }

    [Fact]
    public void A_wrong_key_a_changed_file_or_a_name_outside_the_list_restores_nothing()
    {
        Put("authenticator-key.bin", "kept");
        var (file, _) = Create().Backups.Run("test");
        using var other = RSA.Create(3072);
        Assert.Equal(2, Restore(file!.Path, other, out _));

        var bytes = File.ReadAllBytes(file.Path);
        bytes[^1] ^= 1;
        var changed = Path.Combine(_root, "changed.shipbak");
        File.WriteAllBytes(changed, bytes);
        Assert.Equal(2, Restore(changed, _key, out _));

        foreach (var name in new[] { "../escaped", "authenticators/../../escaped", "oidc-keys.json", "identity.pfx", "/etc/passwd" })
        {
            var forged = Path.Combine(_root, "forged.shipbak");
            File.WriteAllBytes(forged, BackupArchive.Write(_key.ExportSubjectPublicKeyInfoPem(), "linux", "x", _time.Now,
                [new BackupEntry("authenticator-key.bin", [1]), new BackupEntry(name, [2])]));
            Assert.Equal(1, Restore(forged, _key, out _));
        }

        Assert.Equal("kept", File.ReadAllText(_folder.In("authenticator-key.bin")));
        Assert.False(File.Exists(Path.Combine(_root, "escaped")));
    }

    // DPAPI as far as the backup cares: sealed bytes only this "computer" opens, and only with the same entropy.
    private sealed class WindowsFolder(string folder, byte computer) : DpapiBackupFolder(folder)
    {
        public override string DefaultFolder => Path.Combine(Folder, "backups");

        public override void Write(string path, byte[] stored)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, stored);
        }

        public override void WriteNew(string path, byte[] content) => Write(path, content);

        protected override byte[] Protect(byte[] plain, byte[] entropy) => [computer, (byte)entropy.Length, .. entropy, .. plain];

        protected override byte[] Unprotect(byte[] sealedBytes, byte[] entropy) =>
            sealedBytes.Length >= 2 + entropy.Length && sealedBytes[0] == computer && sealedBytes.AsSpan(2, sealedBytes[1]).SequenceEqual(entropy)
                ? sealedBytes[(2 + entropy.Length)..]
                : throw new CryptographicException("Sealed elsewhere.");
    }

    [Fact]
    public void The_passkey_folders_lock_file_never_goes_in_a_backup()
    {
        var folder = new WindowsFolder(Path.Combine(_root, "dc1"), 1);
        folder.Write(folder.PathOf("passkeys/S-1.bin")!, folder.Seal("passkeys/S-1.bin", [1]));
        File.WriteAllBytes(Path.Combine(folder.Folder, "passkeys", Ship.WebAuthn.FilePasskeyStore.LockName), []);

        Assert.Equal(["passkeys/S-1.bin"], folder.Names());
        Assert.Null(folder.PathOf("passkeys/" + Ship.WebAuthn.FilePasskeyStore.LockName));
    }

    [Fact]
    public void A_windows_backup_is_sealed_again_for_the_computer_that_restores_it()
    {
        var first = new WindowsFolder(Path.Combine(_root, "dc1"), 1);
        string[] sealedNames = ["authenticator-key.bin", "answer-pepper.bin", "mail-password.bin", "push-ntfy-token.bin", "alert-webhook-secret.bin", "authenticators/S-1.bin", "passkeys/S-1.bin", "responses/S-1.bin", "push/S-1.bin"];
        foreach (var name in sealedNames)
        {
            first.Write(first.PathOf(name)!, first.Seal(name, Encoding.UTF8.GetBytes(name)));
        }

        first.Write(first.PathOf("policy.json")!, "{}"u8.ToArray());
        first.Write(Path.Combine(first.Folder, "oidc-keys.json"), "{}"u8.ToArray());
        var policy = new BackupPolicy { PublicKey = _key.ExportSubjectPublicKeyInfoPem() };
        var (file, problem) = new Backups(first, new Monitor(policy), _time, NullLogger<Backups>.Instance).Run("test");
        Assert.Null(problem);

        var second = new WindowsFolder(Path.Combine(_root, "dc2"), 2);
        Directory.CreateDirectory(second.Folder);
        var keyPath = Path.Combine(_root, "private.pem");
        File.WriteAllText(keyPath, _key.ExportPkcs8PrivateKeyPem());
        using var output = new StringWriter();
        Assert.Equal(0, BackupRestore.Run(second, file!.Path, keyPath, output, output, null, () => null));

        foreach (var name in sealedNames)
        {
            Assert.Equal(name, Encoding.UTF8.GetString(second.Open(name, File.ReadAllBytes(second.PathOf(name)!))));
        }

        Assert.Equal("{}", File.ReadAllText(second.PathOf("policy.json")!));
        Assert.False(File.Exists(Path.Combine(second.Folder, "oidc-keys.json")));

        // A Linux broker keeps secrets differently, so it refuses the file.
        Assert.Equal(1, Restore(file.Path, _key, out var refusal));
        Assert.Contains("windows broker", refusal, StringComparison.Ordinal);
    }

    [Fact]
    public void A_windows_restore_keeps_the_stronger_confirm_settings_and_says_so()
    {
        var folder = new WindowsFolder(Path.Combine(_root, "dc"), 1);
        var policyPath = folder.PathOf("policy.json")!;
        // As Windows editors save it, with a byte order mark.
        folder.Write(policyPath, [.. Encoding.UTF8.Preamble, .. """{ "Admin": { "Group": "Admins", "ConfirmItsYou": false, "RequireFreshSignIn": false } }"""u8]);
        var policy = new BackupPolicy { PublicKey = _key.ExportSubjectPublicKeyInfoPem() };
        var (file, _) = new Backups(folder, new Monitor(policy), _time, NullLogger<Backups>.Instance).Run("test");
        folder.Write(policyPath, """{ "Admin": { "Group": "Admins" }, "Helpdesk": { "MaxSignInAge": "00:05:00" } }"""u8.ToArray());
        var keyPath = Path.Combine(_root, "private.pem");
        File.WriteAllText(keyPath, _key.ExportPkcs8PrivateKeyPem());
        using var output = new StringWriter();

        Assert.Equal(0, BackupRestore.Run(folder, file!.Path, keyPath, output, output, null, () => null));

        Assert.Contains("choices were kept (Admin, Helpdesk)", output.ToString(), StringComparison.Ordinal);
        var restored = BrokerPolicy.Parse(File.ReadAllText(policyPath));
        Assert.True(BrokerPolicy.Read<AdminPolicy>(restored, "Admin").ConfirmItsYou);
        Assert.Equal(TimeSpan.FromMinutes(5), BrokerPolicy.Read<HelpdeskPolicy>(restored, "Helpdesk").MaxSignInAge);
    }

    [Fact]
    public void A_running_brokers_folder_is_left_alone()
    {
        Put("authenticator-key.bin", "kept");
        var (file, _) = Create().Backups.Run("test");
        using var running = BackupRestore.Lock(_folder.Path);

        Assert.Equal(1, Restore(file!.Path, _key, out var output));
        Assert.Contains("Stop it first", output, StringComparison.Ordinal);
    }

    [Fact]
    public void Another_folder_must_already_exist_and_not_be_the_systems()
    {
        var (backups, policy) = Create();
        var other = Path.Combine(_root, "elsewhere");
        policy.Folder = other;
        Assert.NotNull(backups.Run("test").Problem);
        Assert.False(Directory.Exists(other));

        Directory.CreateDirectory(other);
        Assert.Null(backups.Run("test").Problem);

        policy.Folder = OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : "/etc";
        Assert.NotNull(backups.Run("test").Problem);
        Assert.Contains(policy.Validate(new(policy)), result => result.MemberNames.Contains(nameof(BackupPolicy.Folder)));
    }

    [Fact]
    public void Only_the_newest_backups_are_kept_and_other_files_are_never_deleted()
    {
        var (backups, _) = Create(keep: 2);
        Put("backups/ship-backup-notes.txt", "mine");
        for (var i = 0; i < 4; i++)
        {
            _time.Now = _time.Now.AddMinutes(1);
            Assert.Null(backups.Run("test").Problem);
        }

        Assert.Equal([_time.Now, _time.Now.AddMinutes(-1)], backups.List().Select(file => file.Created));
        Assert.True(File.Exists(_folder.In("backups/ship-backup-notes.txt")));
    }

    [Fact]
    public void The_schedule_runs_once_after_its_time_and_again_the_next_day()
    {
        var (backups, policy) = Create();
        policy.ScheduleEnabled = true;
        policy.RunTime = "02:30";
        var worker = new BackupWorker(backups, new Monitor(policy), _time);

        worker.Check();
        worker.Check();
        Assert.Single(backups.List());

        _time.Now = new(2026, 3, 11, 2, 0, 0, TimeSpan.Zero);
        worker.Check();
        Assert.Single(backups.List());

        _time.Now = new(2026, 3, 11, 2, 31, 0, TimeSpan.Zero);
        worker.Check();
        Assert.Equal(2, backups.List().Count);
        Assert.Null(worker.LastProblem);
    }

    [Fact]
    public void Only_a_large_enough_public_key_and_a_local_folder_are_accepted()
    {
        using var small = RSA.Create(2048);
        Assert.Null(BackupArchive.CheckPublicKey(_key.ExportSubjectPublicKeyInfoPem()));
        Assert.Contains("private key", BackupArchive.CheckPublicKey(_key.ExportPkcs8PrivateKeyPem()), StringComparison.Ordinal);
        Assert.NotNull(BackupArchive.CheckPublicKey(small.ExportSubjectPublicKeyInfoPem()));
        Assert.NotNull(BackupArchive.CheckPublicKey("hello"));

        var policy = new BackupPolicy { Folder = @"\\server\share", ScheduleEnabled = true };
        Assert.Equal(2, policy.Validate(new(policy)).Count());
    }
}
