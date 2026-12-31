// The permission tests skip themselves on Windows; the analyzer can't see that.
#pragma warning disable CA1416
using System.Security.Cryptography;
using Ship.Broker.Core.Mail;
using Ship.Broker.Linux;
using Ship.Broker.Linux.Storage;

namespace Ship.Tests.LinuxBroker;

/// <summary>The Linux broker's data folder, key files and sealed secrets.</summary>
public sealed class BrokerStorageTests
{
    [Fact]
    public void Folder_names_its_files_inside_itself()
    {
        var folder = new BrokerFolder(Path.Combine(Path.GetTempPath(), "ship-data"));

        Assert.Equal(Path.Combine(folder.Path, "broker.json"), folder.BrokerSettingsPath);
        Assert.Equal(Path.Combine(folder.Path, "ldap.json"), folder.LdapSettingsPath);
        Assert.Equal(Path.Combine(folder.Path, "answer-pepper.bin"), folder.In("answer-pepper.bin"));
    }

    [Fact]
    public void Folder_is_made_when_missing_and_is_private_to_its_user()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix permission bits.");
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(Path.Combine(temp.Path, "data"));

        folder.Ensure();

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(folder.Path));
    }

    [Fact]
    public void Folder_that_others_could_read_is_tightened()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix permission bits.");
        using var temp = new TempDirectory();
        var path = Path.Combine(temp.Path, "data");
        Directory.CreateDirectory(path);
        File.SetUnixFileMode(path, (UnixFileMode)0b111_111_101);

        new BrokerFolder(path).Ensure();

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(path));
    }

    [Fact]
    public void Folder_that_is_a_link_is_refused()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Creating links needs privileges on Windows.");
        using var temp = new TempDirectory();
        var real = Directory.CreateDirectory(Path.Combine(temp.Path, "real")).FullName;
        var link = Path.Combine(temp.Path, "link");
        Directory.CreateSymbolicLink(link, real);

        var error = Assert.Throws<InvalidOperationException>(new BrokerFolder(link).Ensure);

        Assert.Contains("link", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Folder_owned_by_someone_else_is_refused_even_when_it_is_already_private()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Reads the owner with statx.");
        using var temp = new TempDirectory();
        var path = Path.Combine(temp.Path, "data");
        new BrokerFolder(path).Ensure(); // Ours, mode 0700: accepted again below.
        new BrokerFolder(path).Ensure();

        // Giving a folder away needs root, so the broker stands for another user instead: the root and non-root cases alike.
        var error = Assert.Throws<InvalidOperationException>(new BrokerFolder(path) { CurrentUser = () => uint.MaxValue - 1 }.Ensure);

        Assert.Contains("isn't owned", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Key_file_is_made_once_and_read_back_by_the_next_instance()
    {
        using var temp = new TempDirectory();
        var path = Path.Combine(temp.Path, "key.bin");

        var first = new RandomKeyFile(path, "things stop working").Value.ToArray();
        var second = new RandomKeyFile(path, "things stop working").Value.ToArray();

        Assert.Equal(RandomKeyFile.Length, first.Length);
        Assert.Equal(first, second);
        Assert.Equal(first, File.ReadAllBytes(path));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }
    }

    [Fact]
    public void Key_file_status_does_not_create_the_key()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(temp.Path);

        var status = new AnswerPepperKeyFile(folder).Status;

        Assert.True(status.Persistent);
        Assert.Null(status.CreatedAt);
        Assert.Contains(folder.Path, status.Location, StringComparison.Ordinal);
        Assert.False(File.Exists(folder.In("answer-pepper.bin")));
    }

    [Fact]
    public void Damaged_key_file_is_reported_and_never_replaced()
    {
        using var temp = new TempDirectory();
        var path = Path.Combine(temp.Path, "key.bin");
        File.WriteAllBytes(path, [1, 2, 3]);

        var error = Assert.Throws<InvalidOperationException>(() => new RandomKeyFile(path, "users start over").Value);

        Assert.Contains("damaged", error.Message, StringComparison.Ordinal);
        Assert.Contains("users start over", error.Message, StringComparison.Ordinal);
        Assert.Equal<byte>([1, 2, 3], File.ReadAllBytes(path));
    }

    [Fact]
    public void Sealed_secrets_open_for_their_purpose_only()
    {
        using var temp = new TempDirectory();
        var sealer = SecretSealer.In(new BrokerFolder(temp.Path));
        byte[] secret = "correct horse battery staple"u8.ToArray();

        var sealedBytes = sealer.Seal(secret, "SMTP password");

        Assert.Equal(secret, sealer.Open(sealedBytes, "SMTP password"));
        Assert.Throws<AuthenticationTagMismatchException>(() => sealer.Open(sealedBytes, "push token"));
        Assert.Equal(-1, sealedBytes.AsSpan().IndexOf("horse"u8));
    }

    [Fact]
    public void Sealed_secret_that_was_changed_or_cut_short_is_refused()
    {
        using var temp = new TempDirectory();
        var sealer = SecretSealer.In(new BrokerFolder(temp.Path));
        var sealedBytes = sealer.Seal("secret"u8.ToArray(), "SMTP password");

        var changed = (byte[])sealedBytes.Clone();
        changed[^1] ^= 1;

        Assert.ThrowsAny<CryptographicException>(() => sealer.Open(changed, "SMTP password"));
        Assert.ThrowsAny<CryptographicException>(() => sealer.Open(sealedBytes[..10], "SMTP password"));
        Assert.ThrowsAny<CryptographicException>(() => sealer.Open([], "SMTP password"));
    }

    [Fact]
    public void Sealed_secret_cannot_be_opened_with_another_master_key()
    {
        using var temp = new TempDirectory();
        var sealedBytes = new SecretSealer(Path.Combine(temp.Path, "a.key")).Seal("secret"u8.ToArray(), "SMTP password");

        Assert.ThrowsAny<CryptographicException>(() => new SecretSealer(Path.Combine(temp.Path, "b.key")).Open(sealedBytes, "SMTP password"));
    }

    [Fact]
    public void Mail_password_file_keeps_the_password_sealed_on_disk()
    {
        using var temp = new TempDirectory();
        var sealer = SecretSealer.In(new BrokerFolder(temp.Path));
        var path = Path.Combine(temp.Path, "mail-password.bin");
        var store = new MailPasswordFile(path, sealer.For("SMTP password"));

        store.Save("hunter2-hunter2", "smtp.example.com:587");

        var snapshot = store.Load();
        Assert.NotNull(snapshot);
        Assert.Equal("hunter2-hunter2", snapshot.Password);
        Assert.DoesNotContain("hunter2", System.Text.Encoding.Latin1.GetString(File.ReadAllBytes(path)), StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }
    }
}
