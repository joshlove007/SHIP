namespace Ship.Portal.RemoteInstall;

/// <summary>
/// <c>Ship:RemoteInstall</c> in the portal's configuration (for example the environment variable
/// <c>Ship__RemoteInstall__Enabled=false</c>).
/// </summary>
internal sealed class RemoteInstallOptions
{
    public const string SectionName = "Ship:RemoteInstall";

    /// <summary>
    /// Offer "Install it for me" on the setup page, which signs in to a domain controller over WinRM with a domain admin
    /// account typed in once. Default: true. It is only offered by portals built from a release.
    /// </summary>
    public bool Enabled { get; set; } = true;
}
