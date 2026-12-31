namespace Ship.Broker.Core.Passkeys;

/// <summary>
/// Which accounts an admin may remove passkeys from, where the host limits what the console may change: passkeys are in SHIP's
/// own files, so the directory never sees it. Hosts that add none let any admin of the console.
/// </summary>
public interface IPasskeyAdminScope
{
    bool MayRemove(DirectoryAccount admin, DirectoryAccount target);
}
