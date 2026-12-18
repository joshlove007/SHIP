using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Ldap.Client;

namespace Ship.Ldap;

/// <summary>
/// Checks settings for direct LDAP mode before they're used: the password file reads, the server's certificate is trusted,
/// the service account can bind and read the base DN, and the admin group (when given) exists.
/// </summary>
public static class LdapConnectionTest
{
    public static Task<LdapConnectionTestResult> RunAsync(
        LdapConnectionSettings settings, BindPasswordFile password, string? adminGroup, ILoggerFactory loggers, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(loggers);
        return RunAsync(settings, new NovellLdapConnector(settings, password, loggers.CreateLogger<NovellLdapConnector>()), password, adminGroup, cancellationToken);
    }

    internal static async Task<LdapConnectionTestResult> RunAsync(
        LdapConnectionSettings settings, ILdapConnector connector, BindPasswordFile password, string? adminGroup, CancellationToken cancellationToken)
    {
        if (settings.Problems() is [var first, ..])
        {
            return LdapConnectionTestResult.Failed(first);
        }

        if (adminGroup is { } named && (named.Length > 256 || named.Any(char.IsControl) ||
            (named.Contains('=', StringComparison.Ordinal) && named.Contains(',', StringComparison.Ordinal) && !LdapConnectionSettings.IsDistinguishedName(named))))
        {
            return LdapConnectionTestResult.Failed("Enter the admin group's name or distinguished name.");
        }

        if (password.Problem() is { } passwordProblem)
        {
            return LdapConnectionTestResult.Failed(passwordProblem);
        }

        try
        {
            _ = LdapServerCertificate.LoadRoots(settings.CaCertificateFile);
        }
        catch (InvalidOperationException ex)
        {
            return LdapConnectionTestResult.Failed(ex.Message);
        }

        try
        {
            using var session = await connector.OpenAsync(cancellationToken);
            var root = await session.SearchAsync(settings.BaseDn, LdapScope.Base, "(objectClass=*)", ["objectClass"], 1, cancellationToken);
            if (root.Count != 1)
            {
                return LdapConnectionTestResult.Failed($"The service account can't read the base DN {settings.BaseDn}.");
            }

            if (adminGroup is { Length: > 0 } group)
            {
                var isDn = group.Contains('=', StringComparison.Ordinal) && group.Contains(',', StringComparison.Ordinal);
                var groups = settings.IsActiveDirectory ? "(objectCategory=group)" : Filters.OpenLdapFilter.Groups.ToString();
                var found = isDn
                    ? await session.SearchAsync(group, LdapScope.Base, groups, ["cn"], 1, cancellationToken)
                    : await session.SearchAsync(settings.BaseDn, LdapScope.Subtree,
                        $"(&{groups}({(settings.IsActiveDirectory ? "sAMAccountName" : "cn")}={LdapFilter.Escape(group)}))", ["cn"], 2, cancellationToken);
                if (found.Count != 1)
                {
                    return LdapConnectionTestResult.Failed($"The admin group {group} wasn't found (or isn't the only group with that name).");
                }
            }

            return LdapConnectionTestResult.Ok;
        }
        catch (LdapResultException ex)
        {
            return LdapConnectionTestResult.Failed(ex.ResultCode switch
            {
                LdapResultCodes.InvalidCredentials => "The server refused the service account's name or password.",
                LdapResultCodes.NoSuchObject => $"The base DN or the admin group doesn't exist: {ex.DiagnosticMessage}",
                LdapResultCodes.ConnectError => $"Couldn't connect securely to {settings.Server}:{settings.EffectivePort}: {ex.DiagnosticMessage}",
                _ => $"The server answered with LDAP result {ex.ResultCode}: {ex.DiagnosticMessage}",
            });
        }
        catch (BindPasswordException ex)
        {
            return LdapConnectionTestResult.Failed(ex.Message);
        }
    }
}
