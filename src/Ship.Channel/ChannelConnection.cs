using System.Buffers;
using System.Net.WebSockets;
using System.Text.Json;

namespace Ship.Channel;

/// <summary>
/// Reads and writes <see cref="ChannelMessage"/>s on a WebSocket. Sends are serialized because a WebSocket allows only
/// one outstanding send; receives must come from a single loop.
/// </summary>
public sealed class ChannelConnection(WebSocket socket) : IDisposable
{
    // Deliberately never disposed: senders may still hold or wait on it when the connection is disposed, and it
    // owns no OS handle unless AvailableWaitHandle is used.
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private int _disposed;

    public WebSocket Socket { get; } = socket;

    public async Task SendAsync(ChannelMessage message, CancellationToken cancellationToken)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(message, ChannelProtocol.JsonOptions);
        if (bytes.Length > ChannelProtocol.MaxMessageBytes)
        {
            throw new InvalidOperationException($"Channel message is {bytes.Length} bytes; the limit is {ChannelProtocol.MaxMessageBytes}.");
        }

        await _sendLock.WaitAsync(cancellationToken);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                throw new WebSocketException(WebSocketError.InvalidState, "The channel connection is closed.");
            }

            await Socket.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, cancellationToken);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    /// <summary>Returns the next message, or null once the other side has closed the connection.</summary>
    /// <exception cref="ChannelProtocolException">The other side sent something that isn't a valid channel message.</exception>
    public async Task<ChannelMessage?> ReceiveAsync(CancellationToken cancellationToken)
    {
        var buffer = new ArrayBufferWriter<byte>(16 * 1024);
        while (true)
        {
            var memory = buffer.GetMemory(16 * 1024);
            var result = await Socket.ReceiveAsync(memory, cancellationToken);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                if (Socket.State == WebSocketState.CloseReceived)
                {
                    await Socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, cancellationToken);
                }

                return null;
            }

            if (result.MessageType != WebSocketMessageType.Text)
            {
                throw new ChannelProtocolException("Only text messages are allowed on the channel.");
            }

            buffer.Advance(result.Count);
            if (buffer.WrittenCount > ChannelProtocol.MaxMessageBytes)
            {
                throw new ChannelProtocolException($"Channel message exceeds {ChannelProtocol.MaxMessageBytes} bytes.");
            }

            if (result.EndOfMessage)
            {
                break;
            }
        }

        try
        {
            return JsonSerializer.Deserialize<ChannelMessage>(buffer.WrittenSpan, ChannelProtocol.JsonOptions)
                   ?? throw new ChannelProtocolException("Empty channel message.");
        }
        catch (JsonException ex)
        {
            throw new ChannelProtocolException("Malformed channel message.", ex);
        }
    }

    public async Task CloseAsync(WebSocketCloseStatus status, string description, CancellationToken cancellationToken)
    {
        if (Socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
        {
            await Socket.CloseAsync(status, description, cancellationToken);
        }
    }

    /// <summary>Aborts the socket. Sends in progress fail, and later or queued sends fail with a <see cref="WebSocketException"/>.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Socket.Abort();
            Socket.Dispose();
        }
    }
}

public sealed class ChannelProtocolException : Exception
{
    public ChannelProtocolException()
    {
    }

    public ChannelProtocolException(string message)
        : base(message)
    {
    }

    public ChannelProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
