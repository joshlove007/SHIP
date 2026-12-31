namespace Ship.Tests.LinuxBroker;

/// <summary>The systemd unit we ship (<c>deploy/linux/ship-broker.service</c>): mistakes systemd accepts without a word.</summary>
public class SystemdUnitTests
{
    private static string[] Lines()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return File.ReadAllLines(Path.Combine(directory.FullName, "deploy", "linux", "ship-broker.service"));
    }

    [Fact]
    public void Every_environment_value_is_quoted_so_a_name_with_spaces_stays_whole()
    {
        var values = Lines().Where(line => line.StartsWith("Environment=", StringComparison.Ordinal)).ToList();

        Assert.NotEmpty(values);
        Assert.All(values, line => Assert.Matches("^Environment=\"[^\"]+\"$", line));
    }

    [Fact]
    public void The_password_path_needs_nothing_newer_than_LoadCredential()
    {
        var lines = Lines().Where(line => !line.StartsWith('#')).ToList();

        // %d arrived in systemd 251; Ubuntu 22.04 has 249 and Debian 11 has 247.
        Assert.DoesNotContain(lines, line => line.Contains("%d", StringComparison.Ordinal));
        Assert.Contains("Environment=\"SHIP_LDAP_BIND_PASSWORD_FILE=/run/credentials/ship-broker.service/bind-password\"", lines);
    }
}
