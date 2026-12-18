using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Security.Authentication.ExtendedProtection;

namespace Ship.Portal.RemoteInstall;

/// <summary>
/// NTLM through .NET's <see cref="NegotiateAuthentication"/>. In the container this is .NET's own NTLM code (the portal sets
/// <c>System.Net.Security.UseManagedNtlm</c>), so no Kerberos or GSSAPI libraries are needed. The token goes in a
/// <c>Negotiate</c> header, which WinRM accepts, and names the DC (<c>HTTP/host</c>) and, over HTTPS, the TLS channel, so it
/// can't be replayed to another server or through another connection.
/// </summary>
internal sealed class NtlmWinRmAuthentication : IWinRmAuthentication
{
    private readonly NegotiateAuthentication _context;
    private readonly bool _encrypt;

    public NtlmWinRmAuthentication(NetworkCredential credential, string servicePrincipalName, ChannelBinding? binding, bool encrypt)
    {
        _encrypt = encrypt;
        _context = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
        {
            Package = "NTLM",
            Credential = credential,
            TargetName = servicePrincipalName,
            Binding = binding,
            RequiredProtectionLevel = encrypt ? ProtectionLevel.EncryptAndSign : ProtectionLevel.None,
        });
    }

    public bool IsAuthenticated => _context.IsAuthenticated;

    public byte[]? NextToken(ReadOnlySpan<byte> incoming, out bool failed)
    {
        var token = _context.GetOutgoingBlob(incoming, out var status);
        failed = status is not (NegotiateAuthenticationStatusCode.ContinueNeeded or NegotiateAuthenticationStatusCode.Completed) ||
                 (status == NegotiateAuthenticationStatusCode.Completed && _encrypt && !_context.IsEncrypted);
        return failed ? null : token;
    }

    public byte[] Wrap(ReadOnlySpan<byte> message)
    {
        var output = new ArrayBufferWriter<byte>(message.Length + 32);
        var status = _context.Wrap(message, output, requestEncryption: true, out var encrypted);
        if (status != NegotiateAuthenticationStatusCode.Completed || !encrypted)
        {
            throw new WinRmException(WinRmFailure.Protocol, "SHIP couldn't encrypt a message for the domain controller.");
        }

        return output.WrittenSpan.ToArray();
    }

    public byte[] Unwrap(ReadOnlySpan<byte> sealedMessage)
    {
        var output = new ArrayBufferWriter<byte>(sealedMessage.Length);
        var status = _context.Unwrap(sealedMessage, output, out var encrypted);
        if (status != NegotiateAuthenticationStatusCode.Completed || !encrypted)
        {
            throw new WinRmException(WinRmFailure.Protocol, "An answer from the domain controller wasn't encrypted with this connection's key, so it was ignored.");
        }

        return output.WrittenSpan.ToArray();
    }

    public void Dispose() => _context.Dispose();
}
