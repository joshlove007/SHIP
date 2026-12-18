namespace Ship.Portal.RemoteInstall;

internal static class RemoteInstallSetup
{
    public static void AddShipRemoteInstall(this WebApplicationBuilder builder)
    {
        builder.Services.Configure<RemoteInstallOptions>(builder.Configuration.GetSection(RemoteInstallOptions.SectionName));
        builder.Services.AddSingleton<IWinRmConnector, WinRmConnector>();
        builder.Services.AddSingleton<RemoteInstaller>();
    }
}
