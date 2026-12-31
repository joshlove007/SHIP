#pragma warning disable CA1416 // The permission checks skip themselves on Windows; the analyzer can't see that.
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Settings;
using Ship.Broker.Linux;
using Ship.Broker.Linux.Storage;
using Ship.Channel;
using Ship.Ldap;
using Ship.Ldap.Client;
using Ship.Tests.Broker;
using Ship.Tests.Ldap;

namespace Ship.Tests.LinuxBroker;

/// <summary>The OpenID Connect signing keys of the Linux broker, in files in the data folder.</summary>
public sealed class FileOidcKeyStoreTests
{
    private static FileOidcKeyStore Store(TempDirectory temp) =>
        new(new BrokerFolder(temp.Path), SecretSealer.In(new BrokerFolder(temp.Path)));

    [Fact]
    public void A_key_is_made_and_opened_again_by_name_and_signs_like_the_original()
    {
        using var temp = new TempDirectory();
        var store = Store(temp);

        var name = store.CreateKey();
        using var first = store.OpenKey(name);
        using var second = Store(temp).OpenKey(name);

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.Equal(3072, first.KeySize);
        var signature = first.SignData("data"u8, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.True(second.VerifyData("data"u8, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void The_private_key_is_sealed_on_disk_and_private_to_the_broker()
    {
        using var temp = new TempDirectory();
        var store = Store(temp);

        var name = store.CreateKey();

        var file = Assert.Single(Directory.GetFiles(Path.Combine(temp.Path, "oidc")));
        var bytes = File.ReadAllBytes(file);
        Assert.DoesNotContain("PRIVATE KEY", System.Text.Encoding.Latin1.GetString(bytes), StringComparison.Ordinal);
        // PKCS#8 starts with a DER sequence (0x30); sealed content starts with its own version byte.
        Assert.NotEqual(0x30, bytes[0]);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.Combine(temp.Path, "oidc")));
        }

        Assert.NotNull(store.OpenKey(name));
    }

    [Fact]
    public void A_key_that_is_gone_is_null_and_deleting_twice_is_fine()
    {
        using var temp = new TempDirectory();
        var store = Store(temp);
        var name = store.CreateKey();

        store.DeleteKey(name);
        store.DeleteKey(name);

        Assert.Null(store.OpenKey(name));
        Assert.Empty(Directory.GetFiles(Path.Combine(temp.Path, "oidc")));
    }

    [Fact]
    public void A_key_that_cannot_be_read_is_an_error_not_a_missing_key()
    {
        using var temp = new TempDirectory();
        var store = Store(temp);
        var name = store.CreateKey();
        var file = Assert.Single(Directory.GetFiles(Path.Combine(temp.Path, "oidc")));
        // A folder in the file's place: File.Exists says no, and reading it is refused, as for a file the broker may not look at.
        File.Delete(file);
        Directory.CreateDirectory(file);

        var error = Record.Exception(() => store.OpenKey(name));

        Assert.True(error is UnauthorizedAccessException or IOException, error?.GetType().Name ?? "no error");
    }

    [Theory]
    [InlineData("../../etc/passwd")]
    [InlineData("SHIP OIDC signing ../../x")]
    [InlineData("SHIP OIDC signing 0123")]
    [InlineData("other key")]
    public void A_name_the_store_never_made_is_a_damaged_list_not_a_missing_key(string name)
    {
        using var temp = new TempDirectory();
        var store = Store(temp);

        Assert.Throws<CryptographicException>(() => store.OpenKey(name));
        Assert.Throws<CryptographicException>(() => store.DeleteKey(name));
    }

    [Fact]
    public void A_key_file_that_was_changed_cannot_be_opened()
    {
        using var temp = new TempDirectory();
        var store = Store(temp);
        var name = store.CreateKey();
        var file = Assert.Single(Directory.GetFiles(Path.Combine(temp.Path, "oidc")));
        var bytes = File.ReadAllBytes(file);
        bytes[^1] ^= 1;
        File.WriteAllBytes(file, bytes);

        Assert.ThrowsAny<CryptographicException>(() => store.OpenKey(name));
    }

    [Fact]
    public void State_is_none_until_written_and_is_replaced_in_one_step()
    {
        using var temp = new TempDirectory();
        var store = Store(temp);

        Assert.Null(store.ReadState());
        store.WriteState("""{ "keys": [] }""");
        store.WriteState("""{ "keys": [1] }""");

        Assert.Equal("""{ "keys": [1] }""", store.ReadState());
        Assert.Equal(store.StateLocation, Path.Combine(temp.Path, "oidc-keys.json"));
        Assert.Single(Directory.GetFiles(temp.Path, "oidc-keys*"));
    }

    [Fact]
    public async Task The_provider_makes_its_first_key_once_and_a_restarted_broker_uses_it_again()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(Path.Combine(temp.Path, "data"));
        folder.Ensure();
        File.WriteAllText(folder.PolicyPath, """{ "Admin": { "Group": "SHIP Admins" }, "OidcClients": { "Issuer": "https://ship.example.com" } }""");
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);

        async Task<OidcKeySet> KeysAsync()
        {
            var clock = TestBroker.Clock();
            var services = new ServiceCollection();
            services.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
            services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
            services.AddSingleton<TimeProvider>(clock);
            services.AddSingleton<ILdapConnector>(server);
            using var policyFile = BrokerPolicyFile.For(folder);
            services.AddLinuxBroker(folder, server.Settings, new BindPasswordFile(Path.Combine(temp.Path, "none")), new BrokerPolicyDocument(policyFile));
            await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true });
            var response = await provider.GetRequiredService<IBrokerRequestHandler>().SendAsync(clock, OidcOperations.GetKeys, null);
            Assert.True(response.Success, response.ErrorMessage);
            return response.PayloadAs<OidcKeySet>()!;
        }

        var first = await KeysAsync();
        var again = await KeysAsync();

        var key = Assert.Single(first.Keys);
        Assert.Equal("https://ship.example.com", first.Issuer);
        Assert.Equal(OidcKeyStatus.Current, key.Status);
        Assert.Equal(key.Kid, Assert.Single(again.Keys).Kid);
        Assert.Single(Directory.GetFiles(folder.In("oidc")));
    }

    [Fact]
    public async Task An_id_token_for_an_app_is_signed_with_the_file_key_for_someone_the_directory_knows()
    {
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(Path.Combine(temp.Path, "data"));
        folder.Ensure();
        File.WriteAllText(folder.PolicyPath, """
            { "Admin": { "Group": "SHIP Admins" },
              "OidcClients": { "Issuer": "https://ship.example.com" } }
            """);
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        // What Samba keeps on every account, and Sign in with an app reads before it signs anyone in.
        var jordan = server[LdapBroker.Jordan(server)];
        jordan.Set("msDS-User-Account-Control-Computed", "0");
        jordan.Set("accountExpires", "9223372036854775807");
        var clock = TestBroker.Clock();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
        services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton<ILdapConnector>(server);
        using var policyFile = BrokerPolicyFile.For(folder);
        services.AddLinuxBroker(folder, server.Settings, new BindPasswordFile(Path.Combine(temp.Path, "none")), new BrokerPolicyDocument(policyFile));
        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true });
        var broker = provider.GetRequiredService<IBrokerRequestHandler>();
        var signIn = await broker.SendAsync(clock, BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", LdapBroker.Password, TestBroker.PortalSession));
        var session = new SessionRequest(signIn.PayloadAs<SignInResult>()!.Ticket, TestBroker.PortalSession);

        // Registered the way an admin does it: saved in Settings, with a client secret made for it.
        var section = (await broker.SendAsync(clock, SettingsOperations.Get, new SettingsGetRequest(session, OidcClientsPolicy.SectionName)))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        var saved = await broker.SendAsync(clock, SettingsOperations.Update, new SettingsUpdateRequest(session, OidcClientsPolicy.SectionName, section.Version, JsonElement.Parse(
            """{ "Clients": [ { "ClientId": "homeport", "Name": "HomePort", "RedirectUris": [ "https://home.example.test/auth/callback" ], "AllowedGroups": [ "SHIP Admins" ] } ] }""")));
        Assert.True(saved.PayloadAs<SettingsUpdateResult>()!.Saved, saved.ErrorMessage);
        Assert.True((await broker.SendAsync(clock, OidcOperations.NewClientSecret, new OidcClientSecretRequest(session, "homeport"))).Success);

        var response = await broker.SendAsync(clock, OidcOperations.SignIdToken,
            new OidcIdTokenRequest(session, "homeport", "https://home.example.test/auth/callback", ["openid"], "nonce-123"));

        Assert.True(response.Success, response.ErrorMessage);
        var parts = response.PayloadAs<OidcIdTokenResult>()!.IdToken.Split('.');
        var claims = System.Text.Json.Nodes.JsonNode.Parse(Base64Url.DecodeFromChars(parts[1]))!.AsObject();
        Assert.Equal("https://ship.example.com", claims["iss"]!.GetValue<string>());
        Assert.Equal("nonce-123", claims["nonce"]!.GetValue<string>());
        Assert.True(Guid.TryParse(claims["sub"]!.GetValue<string>(), out _));
        var key = Assert.Single((await broker.SendAsync(clock, OidcOperations.GetKeys, null)).PayloadAs<OidcKeySet>()!.Keys);
        using var rsa = RSA.Create(new RSAParameters { Modulus = Base64Url.DecodeFromChars(key.N), Exponent = Base64Url.DecodeFromChars(key.E) });
        Assert.True(rsa.VerifyData(System.Text.Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Base64Url.DecodeFromChars(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }
}
