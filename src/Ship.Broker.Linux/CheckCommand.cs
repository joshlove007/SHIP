using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Ldap;

namespace Ship.Broker.Linux;

/// <summary>
/// <c>ship-broker check</c>: tries the directory connection the way the broker will, and says in plain words what is wrong if it
/// can't. It reads the same settings and the same password file and changes nothing, so it is safe to run on a live broker
/// (for example as a container health check or after editing <c>ldap.json</c>).
/// </summary>
internal static class CheckCommand
{
    public static async Task<int> RunAsync(TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        var folder = BrokerFolder.FromEnvironment();
        var configuration = new ConfigurationBuilder().AddEnvironmentVariables().Build();
        var read = LdapSettingsReader.Read(folder, configuration);
        if (read.Problem is { } problem)
        {
            error.WriteLine(problem);
            return 1;
        }

        if (read.Settings is not { } settings)
        {
            error.WriteLine($"No directory is set up yet. Put the settings in {folder.LdapSettingsPath} or in Ship__Ldap__* environment variables.");
            return 1;
        }

        var password = BindPasswordFile.FromEnvironment();
        var result = await LdapConnectionTest.RunAsync(settings, password, adminGroup: null, NullLoggerFactory.Instance, cancellationToken);
        if (!result.Succeeded)
        {
            error.WriteLine(result.Problem);
            return 1;
        }

        output.WriteLine($"OK: signed in to {settings.Server}:{settings.EffectivePort} as {settings.BindDn} and read {settings.BaseDn}.");
        return 0;
    }
}
