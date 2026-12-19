using System.Text.Json;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// The most a preview's answer may take, as JSON, so it fits one channel message with room for the response around it.
/// A preview whose answer is larger is refused (split the file) before its plan is kept.
/// </summary>
internal sealed record ImportPreviewLimit(long MaxAnswerBytes)
{
    public static ImportPreviewLimit Default { get; } = new(ChannelProtocol.MaxMessageBytes - 256 * 1024);

    /// <summary>Whether <paramref name="answer"/> fits, measured as the channel writes it without keeping the bytes.</summary>
    public bool Fits(AdminImportPlan answer)
    {
        using var counter = new CountingStream();
        JsonSerializer.Serialize(counter, answer, ChannelProtocol.JsonOptions);
        return counter.Length <= MaxAnswerBytes;
    }

    private sealed class CountingStream : Stream
    {
        private long _length;

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => _length;

        public override long Position
        {
            get => _length;
            set => throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count) => _length += count;

        public override void Write(ReadOnlySpan<byte> buffer) => _length += buffer.Length;

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
