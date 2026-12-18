using System.Text;
using System.Text.RegularExpressions;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Ldap.Directory;

namespace Ship.Ldap;

/// <summary>
/// Authenticators in direct LDAP mode (<see cref="AuthenticatorStorage.BrokerFiles"/>, SHIP's encrypted files): one file per
/// user, <c>&lt;SID&gt;.bin</c> in <c>authenticators</c> in the portal's key folder, readable only by the app. Each holds
/// SHIP's own format, whose secret is encrypted with the authenticator key; anything else is refused. A user's own
/// authenticator is saved after SHIP checked them; an admin resetting someone else's is limited to DirectLdap:AdminOus,
/// like the console's other changes. Nothing goes into the directory, so users can't change it over LDAP.
/// </summary>
internal sealed partial class LdapAuthenticatorFiles(string folder, LdapDirectory directory) : IAuthenticatorStore
{
    public AuthenticatorStorage Storage => AuthenticatorStorage.BrokerFiles;

    public async Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var path = FileFor(account);
        return File.Exists(path) ? Encoding.UTF8.GetString(await File.ReadAllBytesAsync(path, cancellationToken)) : null;
    }

    public Task<AuthenticatorWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(actingAs);
        var path = FileFor(account);
        if (!string.Equals(account.Sid, actingAs.Sid, StringComparison.OrdinalIgnoreCase) && !directory.MayAdminChange(actingAs, account, "reset authenticator app"))
        {
            return Task.FromResult(AuthenticatorWriteOutcome.Denied);
        }

        if (value is null)
        {
            // Nothing to remove (even the folder may be gone, after /config/keys was lost) is a finished reset too.
            if (File.Exists(path))
            {
                File.Delete(path);
            }

            return Task.FromResult(AuthenticatorWriteOutcome.Written);
        }

        // Only SHIP's format keeps the secret encrypted; PWM's would leave it readable in the file.
        if (!ShipOtpFormat.IsShipFormat(value))
        {
            return Task.FromResult(AuthenticatorWriteOutcome.Failed);
        }

        PrivateFile.CreateFolder(folder);

        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            PrivateFile.Replace(path, bytes);
        }
        finally
        {
            Array.Clear(bytes);
        }

        return Task.FromResult(AuthenticatorWriteOutcome.Written);
    }

    // Only a SID's digits and dashes ever reach the file name (OpenLDAP accounts have a stand-in SID made from entryUUID).
    private string FileFor(DirectoryAccount account) =>
        Sid().IsMatch(account.Sid)
            ? Path.Combine(folder, account.Sid.ToUpperInvariant() + ".bin")
            : throw new InvalidOperationException("The account's SID can't name a file.");

    [GeneratedRegex(@"\A[Ss]-1(-[0-9]{1,15}){1,15}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Sid();
}
