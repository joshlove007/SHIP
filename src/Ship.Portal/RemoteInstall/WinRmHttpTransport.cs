using System.Globalization;
using System.Net.Sockets;
using System.Security.Authentication.ExtendedProtection;
using System.Text;

namespace Ship.Portal.RemoteInstall;

/// <summary>An open connection to the DC: the stream (TLS for HTTPS) and, for HTTPS, its channel binding.</summary>
internal sealed record WinRmStream(Stream Stream, ChannelBinding? Binding) : IAsyncDisposable
{
    public async ValueTask DisposeAsync()
    {
        Binding?.Dispose();
        await Stream.DisposeAsync();
    }
}

/// <summary>
/// WS-Management over HTTP/1.1, signed in with NTLM. Over HTTPS the SOAP messages go as they are, inside TLS. Over HTTP every
/// message is encrypted with the NTLM session key (WinRM's own message encryption), and an answer that isn't encrypted is
/// refused. NTLM signs in a connection rather than a request, so this keeps one connection open and signs in again only
/// when it has to open a new one.
/// </summary>
internal sealed class WinRmHttpTransport(
    WinRmTarget target,
    Func<CancellationToken, Task<WinRmStream>> open,
    Func<ChannelBinding?, IWinRmAuthentication> authenticate,
    TimeSpan requestTimeout) : IWinRmTransport
{
    public const int MaxResponseBytes = 8 * 1024 * 1024;
    private const int MaxHeaderBytes = 64 * 1024;
    private const string SoapContentType = "application/soap+xml;charset=UTF-8";

    private readonly SemaphoreSlim _gate = new(1, 1);
    private WinRmStream? _connection;
    private HttpReader? _reader;
    private IWinRmAuthentication? _authentication;
    private bool _reconnect;

    public async Task<WinRmReply> SendAsync(string envelope, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(requestTimeout);
            try
            {
                var message = Encoding.UTF8.GetBytes(envelope);
                var response = await SendOnceAsync(message, timeout.Token);
                if (response.StatusCode == 401)
                {
                    // The DC forgot this connection's sign-in without processing the message; sign in again and resend it once.
                    await CloseAsync();
                    response = await SendOnceAsync(message, timeout.Token);
                    if (response.StatusCode == 401)
                    {
                        throw SignInRefused();
                    }
                }

                return response.Reply;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                await CloseAsync();
                throw new WinRmException(WinRmFailure.ConnectionLost, $"The domain controller didn't answer within {requestTimeout.TotalSeconds:0} seconds.");
            }
            catch (OperationCanceledException)
            {
                // A request cut off halfway leaves the connection unusable.
                await CloseAsync();
                throw;
            }
            catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException)
            {
                await CloseAsync();
                throw new WinRmException(WinRmFailure.ConnectionLost, "The connection to the domain controller dropped.", exception);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<(int StatusCode, WinRmReply Reply)> SendOnceAsync(byte[] message, CancellationToken cancellationToken)
    {
        if (_reconnect || _connection is null || _authentication is not { IsAuthenticated: true })
        {
            var reply = await ConnectAndSignInAsync(message, cancellationToken);
            if (reply is not null)
            {
                return (reply.StatusCode, reply);
            }
        }

        var response = target.UseHttps
            ? await ExchangeAsync(SoapContentType, message, authorization: null, cancellationToken)
            : await ExchangeAsync(WinRmEncryption.ContentType, WinRmEncryption.Encrypt(_authentication!, message), authorization: null, cancellationToken);
        return response.StatusCode == 401
            ? (401, new WinRmReply(401, string.Empty))
            : (response.StatusCode, ReadReply(response));
    }

    /// <summary>
    /// Opens a connection and signs in. Over HTTPS the message rides along with the sign-in and the reply to it is returned;
    /// over HTTP the sign-in sends an empty body first (the key that encrypts messages only exists afterwards) and returns null.
    /// </summary>
    private async Task<WinRmReply?> ConnectAndSignInAsync(byte[] message, CancellationToken cancellationToken)
    {
        await CloseAsync();
        try
        {
            _connection = await open(cancellationToken);
        }
        catch (WinRmException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or SocketException or System.Security.Authentication.AuthenticationException)
        {
            throw new WinRmException(WinRmFailure.Unreachable, $"SHIP couldn't connect to {target.Host} on port {target.Port}: {exception.Message}", exception);
        }

        _reader = new HttpReader(_connection.Stream);
        _authentication = authenticate(_connection.Binding);
        var body = target.UseHttps ? message : [];
        var contentType = target.UseHttps ? SoapContentType : WinRmEncryption.ContentType;
        var incoming = Array.Empty<byte>();
        for (var leg = 0; leg < 4; leg++)
        {
            var token = _authentication.NextToken(incoming, out var failed);
            if (failed || token is null)
            {
                throw SignInRefused();
            }

            var response = await ExchangeAsync(contentType, body, "Negotiate " + Convert.ToBase64String(token), cancellationToken);
            if (response.StatusCode != 401)
            {
                if (!_authentication.IsAuthenticated)
                {
                    throw new WinRmException(WinRmFailure.Protocol, $"{target.Host} answered HTTP {response.StatusCode} before the sign-in finished, which WinRM doesn't do.");
                }

                if (target.UseHttps)
                {
                    return ReadReply(response);
                }

                if (response.StatusCode is < 200 or > 299)
                {
                    throw new WinRmException(WinRmFailure.Protocol, $"{target.Host} answered HTTP {response.StatusCode} to the sign-in.");
                }

                return null;
            }

            if (_authentication.IsAuthenticated || ChallengeOf(response) is not { } challenge)
            {
                throw SignInRefused();
            }

            incoming = challenge;
        }

        throw SignInRefused();
    }

    private WinRmReply ReadReply(HttpResponse response)
    {
        if (target.UseHttps)
        {
            return new WinRmReply(response.StatusCode, Encoding.UTF8.GetString(response.Body));
        }

        if (response.Body.Length == 0)
        {
            return new WinRmReply(response.StatusCode, string.Empty);
        }

        if (!WinRmEncryption.IsEncrypted(response.Header("Content-Type")))
        {
            throw new WinRmException(WinRmFailure.Protocol, $"{target.Host} answered without encryption over HTTP, so SHIP stopped.");
        }

        return new WinRmReply(response.StatusCode, Encoding.UTF8.GetString(WinRmEncryption.Decrypt(_authentication!, response.Body)));
    }

    private static byte[]? ChallengeOf(HttpResponse response)
    {
        foreach (var value in response.Headers("WWW-Authenticate"))
        {
            if (value.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    return Convert.FromBase64String(value["Negotiate ".Length..].Trim());
                }
                catch (FormatException)
                {
                    return null;
                }
            }
        }

        return null;
    }

    private async Task<HttpResponse> ExchangeAsync(string contentType, byte[] body, string? authorization, CancellationToken cancellationToken)
    {
        var stream = _connection!.Stream;
        var host = target.Endpoint.Authority;
        var request = new StringBuilder()
            .Append("POST /wsman HTTP/1.1\r\n")
            .Append(CultureInfo.InvariantCulture, $"Host: {host}\r\n")
            .Append("User-Agent: SHIP\r\n")
            .Append("Connection: Keep-Alive\r\n")
            .Append(CultureInfo.InvariantCulture, $"Content-Type: {contentType}\r\n")
            .Append(CultureInfo.InvariantCulture, $"Content-Length: {body.Length}\r\n");
        if (authorization is not null)
        {
            request.Append(CultureInfo.InvariantCulture, $"Authorization: {authorization}\r\n");
        }

        request.Append("\r\n");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request.ToString()), cancellationToken);
        await stream.WriteAsync(body, cancellationToken);
        await stream.FlushAsync(cancellationToken);

        var response = await _reader!.ReadResponseAsync(cancellationToken);
        // When the DC closes this connection, the next message opens and signs in a new one.
        _reconnect |= response.CloseAfter;
        return response;
    }

    private static WinRmException SignInRefused() => new(
        WinRmFailure.SignInRefused,
        "The domain controller didn't accept that username and password, or the account isn't allowed to use WinRM there.");

    private async Task CloseAsync()
    {
        _authentication?.Dispose();
        _authentication = null;
        _reader = null;
        _reconnect = false;
        if (_connection is not null)
        {
            await _connection.DisposeAsync();
            _connection = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync();
        try
        {
            await CloseAsync();
        }
        finally
        {
            _gate.Release();
        }

        _gate.Dispose();
    }

    private sealed record HttpResponse(int StatusCode, IReadOnlyList<KeyValuePair<string, string>> HeaderList, byte[] Body, bool CloseAfter)
    {
        public IEnumerable<string> Headers(string name) =>
            HeaderList.Where(header => string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase)).Select(header => header.Value);

        public string? Header(string name) => Headers(name).FirstOrDefault();
    }

    /// <summary>Reads HTTP/1.1 responses: Content-Length, chunked, or until the connection closes. Sizes are capped.</summary>
    private sealed class HttpReader(Stream stream)
    {
        private readonly byte[] _buffer = new byte[16 * 1024];
        private int _start;
        private int _end;

        public async Task<HttpResponse> ReadResponseAsync(CancellationToken cancellationToken)
        {
            while (true)
            {
                var statusLine = await ReadLineAsync(cancellationToken);
                var parts = statusLine.Split(' ', 3);
                if (parts.Length < 2 || !parts[0].StartsWith("HTTP/1.", StringComparison.Ordinal) ||
                    !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var status) || status is < 100 or > 599)
                {
                    throw new WinRmException(WinRmFailure.Protocol, "The answer wasn't HTTP. Is that the WinRM port?");
                }

                var headers = new List<KeyValuePair<string, string>>();
                var headerBytes = 0;
                for (var line = await ReadLineAsync(cancellationToken); line.Length > 0; line = await ReadLineAsync(cancellationToken))
                {
                    headerBytes += line.Length;
                    var colon = line.IndexOf(':', StringComparison.Ordinal);
                    if (colon <= 0 || headerBytes > MaxHeaderBytes)
                    {
                        throw new WinRmException(WinRmFailure.Protocol, "The domain controller sent HTTP headers SHIP couldn't read.");
                    }

                    headers.Add(new(line[..colon].Trim(), line[(colon + 1)..].Trim()));
                }

                if (status < 200)
                {
                    continue;
                }

                var response = new HttpResponse(status, headers, [], false);
                var closeAfter = response.Headers("Connection").Any(value => value.Contains("close", StringComparison.OrdinalIgnoreCase));
                byte[] body;
                if (response.Headers("Transfer-Encoding").Any(value => value.Contains("chunked", StringComparison.OrdinalIgnoreCase)))
                {
                    body = await ReadChunkedAsync(cancellationToken);
                }
                else if (response.Header("Content-Length") is { } lengthText)
                {
                    if (!int.TryParse(lengthText, NumberStyles.None, CultureInfo.InvariantCulture, out var length) || length > MaxResponseBytes)
                    {
                        throw TooLarge();
                    }

                    body = await ReadExactlyAsync(length, cancellationToken);
                }
                else if (status is 204 or 304)
                {
                    body = [];
                }
                else
                {
                    body = await ReadToEndAsync(cancellationToken);
                    closeAfter = true;
                }

                return response with { Body = body, CloseAfter = closeAfter };
            }
        }

        private async Task<byte[]> ReadChunkedAsync(CancellationToken cancellationToken)
        {
            using var body = new MemoryStream();
            while (true)
            {
                var sizeLine = (await ReadLineAsync(cancellationToken)).Split(';')[0].Trim();
                if (!int.TryParse(sizeLine, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var size) || size < 0 ||
                    body.Length + size > MaxResponseBytes)
                {
                    throw TooLarge();
                }

                if (size == 0)
                {
                    while ((await ReadLineAsync(cancellationToken)).Length > 0)
                    {
                    }

                    return body.ToArray();
                }

                body.Write(await ReadExactlyAsync(size, cancellationToken));
                if ((await ReadLineAsync(cancellationToken)).Length != 0)
                {
                    throw TooLarge();
                }
            }
        }

        private async Task<byte[]> ReadExactlyAsync(int length, CancellationToken cancellationToken)
        {
            var result = new byte[length];
            var copied = 0;
            while (copied < length)
            {
                if (_start == _end && !await FillAsync(cancellationToken))
                {
                    throw new IOException("The connection closed in the middle of an answer.");
                }

                var count = Math.Min(length - copied, _end - _start);
                _buffer.AsSpan(_start, count).CopyTo(result.AsSpan(copied));
                _start += count;
                copied += count;
            }

            return result;
        }

        private async Task<byte[]> ReadToEndAsync(CancellationToken cancellationToken)
        {
            using var body = new MemoryStream();
            do
            {
                body.Write(_buffer, _start, _end - _start);
                _start = _end;
                if (body.Length > MaxResponseBytes)
                {
                    throw TooLarge();
                }
            }
            while (await FillAsync(cancellationToken));

            return body.ToArray();
        }

        private async Task<string> ReadLineAsync(CancellationToken cancellationToken)
        {
            var line = new StringBuilder();
            while (true)
            {
                if (_start == _end && !await FillAsync(cancellationToken))
                {
                    throw new IOException("The connection closed in the middle of an answer.");
                }

                var newline = Array.IndexOf(_buffer, (byte)'\n', _start, _end - _start);
                var stop = newline < 0 ? _end : newline;
                line.Append(Encoding.ASCII.GetString(_buffer, _start, stop - _start));
                _start = newline < 0 ? _end : newline + 1;
                if (line.Length > MaxHeaderBytes)
                {
                    throw new WinRmException(WinRmFailure.Protocol, "The domain controller sent HTTP headers SHIP couldn't read.");
                }

                if (newline >= 0)
                {
                    return line.ToString().TrimEnd('\r');
                }
            }
        }

        private async Task<bool> FillAsync(CancellationToken cancellationToken)
        {
            _start = 0;
            _end = await stream.ReadAsync(_buffer, cancellationToken);
            return _end > 0;
        }

        private static WinRmException TooLarge() =>
            new(WinRmFailure.Protocol, "The domain controller sent an answer SHIP couldn't read (too large or badly framed).");
    }
}
