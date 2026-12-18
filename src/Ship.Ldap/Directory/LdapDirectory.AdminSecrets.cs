using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Ldap.Directory;

// LAPS passwords and BitLocker recovery keys are read as the admin, so Active Directory's confidential-attribute permissions
// decide who sees them. Direct LDAP can't act as the admin (the service account would decide instead), so they're refused
// here like the rest of the computer pages (IAdminObjectDirectory.IsAvailable is false); this is never reached.
internal sealed partial class LdapDirectory : IAdminSecretsDirectory
{
    public Task<LapsDecryption> DecryptLapsPasswordAsync(DirectoryAccount admin, byte[] protectedBlob, CancellationToken cancellationToken) =>
        Task.FromResult(new LapsDecryption(LapsDecryptOutcome.Unsupported));
}
