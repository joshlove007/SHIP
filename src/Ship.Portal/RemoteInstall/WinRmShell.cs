using System.Xml.Linq;

namespace Ship.Portal.RemoteInstall;

/// <summary>A Windows Remote Shell on the DC: runs one command at a time and streams its output. Disposing deletes the shell.</summary>
internal sealed class WinRmShell : IAsyncDisposable
{
    /// <summary>How long the DC holds a Receive open when there's no output yet. Short, so cancelling is quick.</summary>
    public static readonly TimeSpan ReceiveTimeout = TimeSpan.FromSeconds(20);

    private static readonly TimeSpan OperationTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan CleanupTimeout = TimeSpan.FromSeconds(30);

    /// <summary>After a dropped connection, how long WinRM may keep refusing the resent Receive as a duplicate.</summary>
    private static readonly TimeSpan PendingLimit = ReceiveTimeout + TimeSpan.FromSeconds(20);

    private const int MaxReceiveRetries = 3;

    /// <summary>
    /// ERROR_INTERNAL_ERROR, which WinRM answers a resent Receive with while it still holds the original one (whose answer was
    /// lost with the connection), until that one produces output or times out.
    /// </summary>
    private const string PendingDuplicateCode = "1359";

    private readonly IWinRmTransport _transport;
    private readonly Uri _endpoint;
    private readonly string _shellId;

    private WinRmShell(IWinRmTransport transport, Uri endpoint, string shellId)
    {
        _transport = transport;
        _endpoint = endpoint;
        _shellId = shellId;
    }

    /// <summary>How long to wait before asking again while WinRM still holds a Receive from a dropped connection.</summary>
    internal TimeSpan PendingRetryDelay { get; set; } = TimeSpan.FromSeconds(1);

    public static async Task<WinRmShell> OpenAsync(IWinRmTransport transport, Uri endpoint, CancellationToken cancellationToken)
    {
        var reply = await SendAsync(transport, WinRmMessages.CreateShell(endpoint, OperationTimeout), cancellationToken);
        return new WinRmShell(transport, endpoint, WinRmMessages.ReadShellId(reply));
    }

    /// <summary>Runs <paramref name="command"/> and hands its output to <paramref name="output"/> as it arrives.</summary>
    /// <returns>The command's exit code.</returns>
    public async Task<int> RunAsync(string command, string arguments, Action<OutputChunk> output, CancellationToken cancellationToken)
    {
        var commandId = WinRmMessages.ReadCommandId(
            await SendAsync(_transport, WinRmMessages.Command(_endpoint, _shellId, command, arguments, OperationTimeout), cancellationToken));
        try
        {
            var retries = 0;
            long? droppedAt = null;
            while (true)
            {
                XDocument reply;
                try
                {
                    reply = await SendAsync(_transport, WinRmMessages.Receive(_endpoint, _shellId, commandId, ReceiveTimeout), cancellationToken);
                    retries = 0;
                    droppedAt = null;
                }
                catch (WinRmException exception) when (exception.IsOperationTimeout)
                {
                    continue;
                }
                catch (WinRmException exception) when (exception.Failure == WinRmFailure.ConnectionLost && ++retries <= MaxReceiveRetries)
                {
                    // Asking again only risks missing some output; the command keeps running on the DC either way.
                    droppedAt = System.Diagnostics.Stopwatch.GetTimestamp();
                    continue;
                }
                catch (WinRmException exception) when (exception.WsManCode == PendingDuplicateCode && droppedAt is { } since &&
                                                       System.Diagnostics.Stopwatch.GetElapsedTime(since) < PendingLimit)
                {
                    await Task.Delay(PendingRetryDelay, cancellationToken);
                    continue;
                }

                var received = WinRmMessages.ReadReceive(reply, commandId);
                foreach (var chunk in received.Chunks)
                {
                    output(chunk);
                }

                if (received.Done)
                {
                    return received.ExitCode ?? throw new WinRmException(WinRmFailure.Protocol, "The command finished without an exit code.");
                }
            }
        }
        catch (OperationCanceledException)
        {
            await TryAsync(token => SendAsync(_transport, WinRmMessages.Terminate(_endpoint, _shellId, commandId, OperationTimeout), token));
            throw;
        }
    }

    public async ValueTask DisposeAsync() =>
        await TryAsync(token => SendAsync(_transport, WinRmMessages.DeleteShell(_endpoint, _shellId, OperationTimeout), token));

    private static async Task<XDocument> SendAsync(IWinRmTransport transport, string envelope, CancellationToken cancellationToken)
    {
        var reply = await transport.SendAsync(envelope, cancellationToken);
        if (string.IsNullOrWhiteSpace(reply.Body))
        {
            throw new WinRmException(WinRmFailure.Protocol, $"The domain controller answered HTTP {reply.StatusCode} with nothing in it.");
        }

        var document = WinRmMessages.Parse(reply.Body);
        if (WinRmMessages.ReadFault(document) is { } fault)
        {
            throw new WinRmException(WinRmFailure.Fault, fault.Message ?? $"WinRM refused the request ({fault.Subcode ?? fault.Code ?? "no details"}).")
            {
                FaultCode = fault.Subcode ?? fault.Code,
                WsManCode = fault.Code,
                IsOperationTimeout = fault.IsTimeout,
            };
        }

        if (reply.StatusCode is < 200 or > 299)
        {
            throw new WinRmException(WinRmFailure.Protocol, $"The domain controller answered HTTP {reply.StatusCode}.");
        }

        return document;
    }

    // Cleanup after the command (or after it was cancelled) must not hide what happened, so failures here are ignored.
    private static async Task TryAsync(Func<CancellationToken, Task> action)
    {
        using var timeout = new CancellationTokenSource(CleanupTimeout);
        try
        {
            await action(timeout.Token);
        }
        catch (Exception exception) when (exception is WinRmException or OperationCanceledException)
        {
        }
    }
}
