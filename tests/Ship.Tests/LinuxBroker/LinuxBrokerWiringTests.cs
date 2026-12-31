#pragma warning disable CA1416 // The permission checks skip themselves on Windows; the analyzer can't see that.
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core;
using Ship.Broker.Core.Settings;
using Ship.Broker.Linux;
using Ship.Channel;
using Ship.Ldap;
using Ship.Ldap.Client;
using Ship.Tests.Broker;
using Ship.Tests.Ldap;

namespace Ship.Tests.LinuxBroker;

/// <summary>The Linux broker's LDAP settings, and the broker core wired to the data folder's files over a fake LDAP server.</summary>
public sealed class LinuxBrokerWiringTests
{
    private static IConfiguration Environment(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values.ToDictionary(v => v.Key, v => (string?)v.Value)).Build();

    [Fact]
    public void Activity_verify_passes_a_whole_log_and_fails_an_edited_one()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(temp.Path);
        new Ship.Ldap.History.FileAuditLog(LinuxBrokerServices.ActivityFolder(folder))
            .Append(DateTimeOffset.UtcNow, 1001, Ship.Broker.Core.History.AuditLogLevel.Information, "Signed in.");
        using var output = new StringWriter();
        using var error = new StringWriter();

        Assert.Equal(0, ActivityCommand.Verify(folder, output, error));
        var file = Path.Combine(LinuxBrokerServices.ActivityFolder(folder), "activity.jsonl");
        File.WriteAllText(file, File.ReadAllText(file).Replace("Signed in.", "Signed out.", StringComparison.Ordinal));
        Assert.Equal(1, ActivityCommand.Verify(folder, output, error));
        Assert.Contains("Line 1 of activity.jsonl was changed", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Nothing_configured_is_not_a_problem_just_not_set_up()
    {
        using var temp = new TempDirectory();

        var result = LdapSettingsReader.Read(new BrokerFolder(temp.Path), Environment());

        Assert.Null(result.Settings);
        Assert.Null(result.Problem);
    }

    [Fact]
    public void Settings_come_from_ldap_json_in_the_data_folder()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(temp.Path);
        File.WriteAllText(folder.LdapSettingsPath, """
            { "flavor": "Samba", "server": "dc1.home.test", "security": "Ldaps", "baseDn": "DC=home,DC=test",
              "bindDn": "CN=ship,CN=Users,DC=home,DC=test" }
            """);

        var result = LdapSettingsReader.Read(folder, Environment());

        Assert.Null(result.Problem);
        Assert.Equal(DirectoryFlavor.Samba, result.Settings!.Flavor);
        Assert.Equal(636, result.Settings.EffectivePort);
        Assert.Equal("home.test", result.Settings.DnsDomain);
    }

    [Fact]
    public void The_environment_wins_over_the_file()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(temp.Path);
        File.WriteAllText(folder.LdapSettingsPath, """{ "server": "file.example.test" }""");

        var result = LdapSettingsReader.Read(folder, Environment(
            ("Ship:Ldap:Flavor", "samba"), ("Ship:Ldap:Server", "env.example.test"), ("Ship:Ldap:BaseDn", "DC=example,DC=test"),
            ("Ship:Ldap:BindDn", "CN=svc,DC=example,DC=test"), ("Ship:Ldap:Port", "6360")));

        Assert.Null(result.Problem);
        Assert.Equal("env.example.test", result.Settings!.Server);
        Assert.Equal(DirectoryFlavor.Samba, result.Settings.Flavor);
        Assert.Equal(6360, result.Settings.EffectivePort);
    }

    [Theory]
    [InlineData("Ship:Ldap:Password", "hunter2", "password only comes from the file")]
    [InlineData("Ship:Ldap:BindPassword", "hunter2", "password only comes from the file")]
    [InlineData("Ship:Ldap:Colour", "blue", "isn't an LDAP setting")]
    [InlineData("Ship:Ldap:Flavor", "1", "Flavor must be")]
    [InlineData("Ship:Ldap:Security", "Plain", "Security must be")]
    [InlineData("Ship:Ldap:Port", "-1", "Port must be a number")]
    [InlineData("Ship:Ldap:Server", "ldap://dc1", "Enter the server's name")]
    public void Environment_settings_are_read_strictly(string key, string value, string problem)
    {
        using var temp = new TempDirectory();
        var good = new[]
        {
            ("Ship:Ldap:Server", "dc1.example.test"), ("Ship:Ldap:BaseDn", "DC=example,DC=test"), ("Ship:Ldap:BindDn", "CN=svc,DC=example,DC=test"),
        };

        var result = LdapSettingsReader.Read(new BrokerFolder(temp.Path), Environment([.. good.Where(g => g.Item1 != key), (key, value)]));

        Assert.Null(result.Settings);
        Assert.Contains(problem, result.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", result.Problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "bindPassword": "x" }""")]
    [InlineData("""{ "flavor": 2 }""")]
    [InlineData("not json")]
    [InlineData("null")]
    public void A_broken_ldap_json_is_refused(string json)
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(temp.Path);
        File.WriteAllText(folder.LdapSettingsPath, json);

        var result = LdapSettingsReader.Read(folder, Environment());

        Assert.Null(result.Settings);
        Assert.NotNull(result.Problem);
    }

    [Fact]
    public async Task Sign_in_works_through_the_wiring_and_the_secrets_land_in_the_data_folder()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(Path.Combine(temp.Path, "data"));
        folder.Ensure();
        File.WriteAllText(folder.PolicyPath, """{ "Admin": { "Group": "SHIP Admins" } }""");
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var clock = TestBroker.Clock();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
        services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton<ILdapConnector>(server);
        using var policyFile = BrokerPolicyFile.For(folder);
        services.AddLinuxBroker(folder, server.Settings, new BindPasswordFile(Path.Combine(temp.Path, "no-such-password")), new BrokerPolicyDocument(policyFile), options =>
        {
            options.MinimumFailureDuration = TimeSpan.Zero;
            options.AnswerHashIterations = TestBroker.AnswerHashIterations;
        });
        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true });
        var handler = provider.GetRequiredService<IBrokerRequestHandler>();

        var response = await handler.SendAsync(clock, BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", LdapBroker.Password, TestBroker.PortalSession));

        Assert.True(response.Success, response.ErrorMessage);
        Assert.True(File.Exists(folder.In("ticket-key.bin")));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(folder.In("ticket-key.bin")));
        }

        // Backups as an admin sets them up in Settings: paste the public key, save, Back up now.
        var session = new SessionRequest(response.PayloadAs<SignInResult>()!.Ticket, TestBroker.PortalSession);
        var overview = (await handler.SendAsync(clock, SettingsOperations.Get, new SettingsGetRequest(session, "Backup"))).PayloadAs<SettingsOverview>()!;
        using var key = System.Security.Cryptography.RSA.Create(3072);
        var values = System.Text.Json.JsonSerializer.SerializeToElement(new { PublicKey = key.ExportSubjectPublicKeyInfoPem() });
        var saved = (await handler.SendAsync(clock, SettingsOperations.Update, new SettingsUpdateRequest(session, "Backup", overview.Details.Single().Version, values))).PayloadAs<SettingsUpdateResult>()!;
        Assert.True(saved.Saved, string.Join(" ", saved.Errors.Select(error => error.Message)));
        var made = (await handler.SendAsync(clock, SettingsOperations.RunAction, new SettingsActionRequest(session, "Backup", "backup-now"))).PayloadAs<SettingsActionResult>()!;
        Assert.True(made.Succeeded, made.Message);
        var file = Assert.Single(Directory.GetFiles(folder.In("backups"), "*.shipbak"));
        Assert.Contains(Path.GetFileName(file), made.Message, StringComparison.Ordinal);
        var contents = Ship.Broker.Core.Backup.BackupArchive.Read(File.ReadAllBytes(file), key);
        Assert.Contains(contents.Entries, entry => entry.Name == "policy.json");
    }

    [Fact]
    public void A_policy_file_that_cannot_be_parsed_makes_features_refuse_not_fall_back()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(temp.Path);
        File.WriteAllText(folder.PolicyPath, "{ this is not json");
        using var policyFile = BrokerPolicyFile.For(folder);

        var document = new BrokerPolicyDocument(policyFile);

        Assert.NotNull(document.Problem);
    }
}
