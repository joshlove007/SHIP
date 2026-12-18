using System.Text;
using Ship.Broker.Core.Mail;

namespace Ship.Tests.Broker;

/// <summary>The real password file logic (format, one-step replacement, shared reads), with a stand-in for DPAPI and ACLs.</summary>
public class MailPasswordFileTests
{
    private static readonly MailPolicy Server = new() { Host = "mail.example.test", Username = "ship" };
    private static readonly MailPolicy Attacker = new() { Host = "mail.attacker.test", Username = "ship" };

    [Fact]
    public void The_password_and_its_server_are_stored_and_read_as_one()
    {
        using var folder = new TempDirectory();
        var file = new MailPasswordFile(Path.Combine(folder.Path, "mail-password.bin"), new Scrambler());

        MailCredentials.Save(file, Server, "Old-Secret-1");

        Assert.Equal(new MailPasswordSnapshot("Old-Secret-1", MailCredentials.Endpoint(Server)), file.Load());
        Assert.Equal("Old-Secret-1", MailCredentials.PasswordFor(file, Server));
        Assert.Throws<InvalidOperationException>(() => MailCredentials.PasswordFor(file, Attacker));
        Assert.DoesNotContain("Old-Secret-1", Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(folder.Path, "mail-password.bin"))), StringComparison.Ordinal);
    }

    [Fact]
    public void A_password_saved_before_servers_were_recorded_is_held_back_and_the_old_endpoint_file_goes_away()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, "mail-password.bin");
        var protection = new Scrambler();
        File.WriteAllBytes(path, protection.Protect(Encoding.UTF8.GetBytes("Old-Secret-1")));
        File.WriteAllText(Path.Combine(folder.Path, "mail-password.endpoint"), MailCredentials.Endpoint(Server));
        var file = new MailPasswordFile(path, protection);

        Assert.Null(file.Load()!.Endpoint);
        Assert.Throws<InvalidOperationException>(() => MailCredentials.PasswordFor(file, Server));

        MailCredentials.Save(file, Server, "New-Secret-2");

        Assert.Equal("New-Secret-2", MailCredentials.PasswordFor(file, Server));
        Assert.False(File.Exists(Path.Combine(folder.Path, "mail-password.endpoint")));
    }

    [Fact]
    public void A_save_cut_short_leaves_the_old_password_with_its_old_server()
    {
        using var folder = new TempDirectory();
        var protection = new Scrambler();
        var file = new MailPasswordFile(Path.Combine(folder.Path, "mail-password.bin"), protection);
        MailCredentials.Save(file, Server, "Old-Secret-1");

        protection.FailWrites = true;
        Assert.ThrowsAny<IOException>(() => MailCredentials.Save(file, Attacker, "New-Secret-2"));

        Assert.Equal("Old-Secret-1", MailCredentials.PasswordFor(file, Server));
        Assert.Throws<InvalidOperationException>(() => MailCredentials.PasswordFor(file, Attacker));
        Assert.Single(Directory.GetFiles(folder.Path));
    }

    [Fact]
    public async Task Saves_racing_sends_never_pair_a_password_with_another_server()
    {
        using var folder = new TempDirectory();
        var file = new MailPasswordFile(Path.Combine(folder.Path, "mail-password.bin"), new Scrambler());
        MailCredentials.Save(file, Server, "Old-Secret-1");
        var expected = new HashSet<MailPasswordSnapshot>
        {
            new("Old-Secret-1", MailCredentials.Endpoint(Server)),
            new("New-Secret-2", MailCredentials.Endpoint(Attacker)),
        };
        using var stop = new CancellationTokenSource();
        var seen = new System.Collections.Concurrent.ConcurrentBag<MailPasswordSnapshot>();

        using var started = new CountdownEvent(4);
        var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            seen.Add(file.Load()!);
            started.Signal();
            while (!stop.IsCancellationRequested)
            {
                seen.Add(file.Load()!);
            }
        })).ToList();

        // On a busy machine the readers may start late; make sure they really race the saves.
        Assert.True(started.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
        for (var i = 0; i < 100; i++)
        {
            // Every save has to get through, even while the file is being read.
            MailCredentials.Save(file, i % 2 == 0 ? Attacker : Server, i % 2 == 0 ? "New-Secret-2" : "Old-Secret-1");
        }

        await stop.CancelAsync();
        await Task.WhenAll(readers);

        Assert.NotEmpty(seen);
        Assert.All(seen, snapshot => Assert.Contains(snapshot, expected));
    }

    /// <summary>Reversible scrambling instead of DPAPI, and plain files instead of ACLs.</summary>
    private sealed class Scrambler : IMailPasswordProtection
    {
        public bool FailWrites { get; set; }

        public byte[] Protect(byte[] plain) => [.. plain.Select(b => (byte)(b ^ 0x5A))];

        public byte[] Unprotect(byte[] protectedData) => Protect(protectedData);

        public Stream Create(string path) => FailWrites
            ? new FailingStream(new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            : new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);

        public void Secure(string path)
        {
        }
    }

    /// <summary>A write that fails halfway, like a full disk.</summary>
    private sealed class FailingStream(FileStream inner) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => inner.Length;

        public override long Position { get => inner.Position; set => throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count)
        {
            inner.Write(buffer, offset, count / 2);
            throw new IOException("There is not enough space on the disk.");
        }

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}