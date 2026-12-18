using System.Security.Authentication;
using Microsoft.Extensions.Logging;
using Novell.Directory.Ldap;

namespace Ship.Ldap.Client;

/// <summary>
/// The real connection, over the managed Novell LDAP client (no native libraries, so the container needs nothing extra).
/// Every connection is LDAPS or StartTLS, checked by <see cref="LdapServerCertificate"/>, before any bind is sent.
/// </summary>
internal sealed partial class NovellLdapConnector(LdapConnectionSettings settings, BindPasswordFile passwordFile, ILogger<NovellLdapConnector> logger) : ILdapConnector
{
    private const int TimeoutMilliseconds = 15_000;

    private readonly Lazy<LdapServerCertificate> _certificate = new(() => LdapServerCertificate.For(settings), LazyThreadSafetyMode.PublicationOnly);

    public Task<ILdapSession> OpenAsync(CancellationToken cancellationToken)
    {
        // Read for every connection, so a rotated secret applies without a restart. Never logged.
        var password = passwordFile.Read();
        return ConnectAsync(settings.BindDn, password, cancellationToken);
    }

    public Task<ILdapSession> OpenAsUserAsync(string distinguishedName, string password, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(distinguishedName);
        // An empty password is an unauthenticated bind (RFC 4513), which most servers accept: never a valid sign-in.
        return string.IsNullOrEmpty(password)
            ? throw new LdapResultException(LdapResultCodes.InvalidCredentials, "An empty password is never accepted.")
            : ConnectAsync(distinguishedName, password, cancellationToken, askPasswordPolicy: true);
    }

    // A user's bind asks for the password policy control, so a grace login or a password that must be changed first can be
    // told apart from a plain success (OpenLDAP's ppolicy lets both bind).
    private async Task<ILdapSession> ConnectAsync(string bindDn, string password, CancellationToken cancellationToken, bool askPasswordPolicy = false)
    {
        var certificate = _certificate.Value;
        string? refusal = null;
        var options = new LdapConnectionOptions()
            .ConfigureSslProtocols(SslProtocols.Tls12 | SslProtocols.Tls13)
            .ConfigureRemoteCertificateValidationCallback((_, presented, chain, errors) =>
            {
                refusal = certificate.Check(presented, chain, errors);
                return refusal is null;
            });
        if (settings.Security == LdapSecurity.Ldaps)
        {
            options.UseSsl();
        }

        var connection = new LdapConnection(options) { ConnectionTimeout = TimeoutMilliseconds };
        connection.Constraints = new LdapConstraints { TimeLimit = TimeoutMilliseconds, ReferralFollowing = false };
        try
        {
            await connection.ConnectAsync(settings.Server, settings.EffectivePort, cancellationToken);
            if (settings.Security == LdapSecurity.StartTls)
            {
                await connection.StartTlsAsync(cancellationToken);
            }

            // Never send a password over a connection that isn't encrypted, whatever the library did.
            if (!(connection.SecureSocketLayer || connection.Tls))
            {
                throw new LdapResultException(LdapResultCodes.ConfidentialityRequired, "The connection isn't encrypted, so nothing was sent.");
            }

            if (!askPasswordPolicy)
            {
                await connection.BindAsync(bindDn, password, cancellationToken);
                return new NovellLdapSession(connection);
            }

            var constraints = new LdapConstraints { TimeLimit = TimeoutMilliseconds, ReferralFollowing = false };
            constraints.SetControls(new Novell.Directory.Ldap.LdapControl(LdapAsn.PasswordPolicyOid, false, null));
            try
            {
                await connection.BindAsync(LdapConnection.LdapV3, bindDn, password, constraints, cancellationToken);
            }
            catch (LdapException ex) when (refusal is null && PasswordPolicyOf(connection) is { } refused)
            {
                connection.Dispose();
                throw new LdapResultException(ex.ResultCode, ex.LdapErrorMessage ?? ex.Message, ex) { BindPolicy = refused };
            }

            return new NovellLdapSession(connection, PasswordPolicyOf(connection));
        }
        catch (LdapException ex)
        {
            connection.Dispose();
            if (refusal is not null)
            {
                LogCertificateRefused(logger, settings.Server, refusal);
            }

            throw new LdapResultException(ex.ResultCode, refusal is null ? ex.LdapErrorMessage ?? ex.Message : $"certificate refused: {refusal}", ex);
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or System.Net.Sockets.SocketException or TimeoutException)
        {
            connection.Dispose();
            if (refusal is not null)
            {
                LogCertificateRefused(logger, settings.Server, refusal);
            }

            throw new LdapResultException(LdapResultCodes.ConnectError, refusal is null ? ex.Message : $"certificate refused: {refusal}", ex);
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static PasswordPolicyResponse? PasswordPolicyOf(LdapConnection connection) =>
        connection.ResponseControls?.FirstOrDefault(control => control.Id == LdapAsn.PasswordPolicyOid) is { } control
            ? LdapAsn.PasswordPolicy(control.GetValue()) ?? new PasswordPolicyResponse(null, null, null)
            : null;

    [LoggerMessage(EventId = 3203, Level = LogLevel.Warning, Message = "Refused the certificate of the directory server {Server}: {Reason}.")]
    private static partial void LogCertificateRefused(ILogger logger, string server, string reason);
}
