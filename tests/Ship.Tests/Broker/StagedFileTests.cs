using Ship.Broker.Core;

namespace Ship.Tests.Broker;

public class StagedFileTests
{
    [Fact]
    public void A_save_that_starts_while_another_is_still_writing_doesnt_share_its_staging_file()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, "answers.bin");
        string? innerResult = null;

        // While the first save is writing, a second save of the same file runs to the end.
        StagedFile.Write(path, "first"u8.ToArray(), staging => new HookStream(new FileStream(staging, FileMode.CreateNew), () =>
        {
            StagedFile.Write(path, "second"u8.ToArray());
            innerResult = File.ReadAllText(path);
        }));

        Assert.Equal("second", innerResult);
        Assert.Equal("first", File.ReadAllText(path));
        Assert.Equal([path], Directory.GetFiles(folder.Path));
    }

    [Fact]
    public void A_failed_save_leaves_the_file_as_it_was_and_no_staging_file()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, "answers.bin");
        StagedFile.Write(path, "kept"u8.ToArray());

        Assert.Throws<IOException>(() => StagedFile.Write(path, "lost"u8.ToArray(),
            staging => new HookStream(new FileStream(staging, FileMode.CreateNew), () => throw new IOException("The disk is full."))));

        Assert.Equal("kept", File.ReadAllText(path));
        Assert.Equal([path], Directory.GetFiles(folder.Path));
    }

    /// <summary>A file stream that runs something just before its content is written.</summary>
    private sealed class HookStream(FileStream inner, Action beforeWrite) : Stream
    {
        private Action? _beforeWrite = beforeWrite;

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => inner.Length;

        public override long Position { get => inner.Position; set => throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            var hook = Interlocked.Exchange(ref _beforeWrite, null);
            hook?.Invoke();
            inner.Write(buffer);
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