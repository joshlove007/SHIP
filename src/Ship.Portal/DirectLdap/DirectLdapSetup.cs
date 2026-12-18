using Ship.Portal.Hosting;

namespace Ship.Portal.DirectLdap;

internal static class DirectLdapSetup
{
    /// <summary>
    /// Direct LDAP mode: its settings (environment or ldap.json), and the host that runs the broker logic in this process
    /// when they're there. Without them nothing changes: the portal waits for a broker as usual.
    /// </summary>
    public static void AddShipDirectLdap(this WebApplicationBuilder builder, PortalHostingOptions hosting)
    {
        var dataPath = hosting.GetDataPath(builder.Environment.ContentRootPath);
        builder.Services.AddSingleton(new LdapModeStore(dataPath, builder.Configuration));
        builder.Services.AddSingleton(new DirectLdapOptions(dataPath, PrivateDirectory.Ensure(Path.Combine(dataPath, "keys")).FullName));
        builder.Services.AddSingleton<DirectLdapHost>();
        builder.Services.AddHostedService(provider => provider.GetRequiredService<DirectLdapHost>());
        builder.Services.AddSingleton<DirectLdapSetupService>();
    }
}
