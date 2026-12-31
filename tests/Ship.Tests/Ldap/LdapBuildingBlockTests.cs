using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.People;
using Ship.Ldap;
using Ship.Ldap.Client;
using Ship.Ldap.Directory;
using Ship.Ldap.Filters;
using Ship.Portal.DirectLdap;

namespace Ship.Tests.Ldap;

/// <summary>The pieces direct LDAP mode is built from: filters, identifiers, certificates, the password file and the settings.</summary>
public class LdapBuildingBlockTests
{
    [Theory]
    [InlineData("(&(objectCategory=person)(objectClass=user)(|(displayName=*ann\\2a*)(sAMAccountName=ann)))")]
    [InlineData("(!(userAccountControl:1.2.840.113556.1.4.803:=2))")]
    [InlineData("(memberOf:1.2.840.113556.1.4.1941:=CN=Service Accounts\\5c, Robots,OU=Groups,DC=example,DC=test)")]
    [InlineData("(objectGUID=\\01\\ff\\00)")]
    [InlineData("(&)")]
    public void Filters_read_back_exactly_as_written(string filter) =>
        Assert.Equal(filter, LdapFilterParser.Parse(filter).ToString());

    [Theory]
    [InlineData("objectClass=*")]
    [InlineData("(cn=a)(cn=b)")]
    [InlineData("(cn=a(b))")]
    [InlineData("(cn=\\zz)")]
    [InlineData("(cn=a")]
    [InlineData("(=a)")]
    [InlineData("(memberOf:dn:dn:=x)")]
    public void Malformed_filters_are_refused(string filter) =>
        Assert.Throws<FormatException>(() => LdapFilterParser.Parse(filter));

    [Fact]
    public void Active_Directory_people_filters_become_OpenLDAP_filters_that_never_widen()
    {
        var visibility = PeopleDirectoryText.VisibilityFilter(excludeDisabled: true, ["cn=Robots,dc=example,dc=test"]);
        var filter = PeopleDirectoryText.SearchFilter(visibility, ["ann"], ["displayName", "sAMAccountName", "department"]);
        var members = new Dictionary<string, LdapFilterNode>
        {
            ["cn=Robots,dc=example,dc=test"] = new OrFilter([LdapFilterNode.Equal("entryDN", "uid=r2,dc=example,dc=test"), LdapFilterNode.Equal("uid", "c3po")]),
        };

        var translated = OpenLdapFilter.Translate(LdapFilterParser.Parse(filter), name => name switch
        {
            "sAMAccountName" => "uid",
            "department" => "departmentNumber",
            _ => name,
        }, members).ToString();

        Assert.Equal(
            "(&(&(objectClass=person)(&(objectClass=inetOrgPerson)(uid=*))(!(|))(!(pwdAccountLockedTime=000001010000Z))" +
            "(!(|(entryDN=uid=r2,dc=example,dc=test)(uid=c3po))))" +
            "(|(displayName=*ann*)(uid=*ann*)(departmentNumber=*ann*)))",
            translated);
        Assert.Throws<NotSupportedException>(() => OpenLdapFilter.Translate(LdapFilterParser.Parse("(userAccountControl:1.2.840.113556.1.4.803:=16)"), name => name, members));
        Assert.Throws<NotSupportedException>(() => OpenLdapFilter.Translate(LdapFilterParser.Parse("(memberOf:1.2.840.113556.1.4.1941:=cn=Unknown)"), name => name, members));
    }
    [Fact]
    public void The_pending_accounts_filter_asks_OpenLDAP_only_about_attributes_it_has()
    {
        // A test on an attribute the server doesn't know is Undefined, and so is its negation: nothing would ever match.
        var translated = OpenLdapFilter.Translate(
            LdapFilterParser.Parse(Ship.Broker.Core.Registration.PendingRegistrations.Filter),
            name => name,
            new Dictionary<string, LdapFilterNode>()).ToString();

        Assert.DoesNotContain("lastLogonTimestamp", translated, StringComparison.Ordinal);
        Assert.Contains("(pwdAccountLockedTime=000001010000Z)", translated, StringComparison.Ordinal);
    }

    [Fact]
    public void SIDs_round_trip_and_OpenLDAP_stand_ins_never_look_like_built_in_accounts()
    {
        const string sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        var uuid = Guid.Parse("ffffffff-ffff-ffff-ffff-0000000001f4");

        var standIn = SidText.StandInFor(uuid);

        Assert.Equal(sid, SidText.FromBytes(SidText.ToBytes(sid)));
        Assert.Null(SidText.ToBytes("S-1-5-21-x"));
        Assert.Equal(uuid, SidText.EntryUuidOf(standIn));
        Assert.Null(SidText.EntryUuidOf(sid));
        // The last part is the UUID's last 32 bits (here 500) plus 2^32, so it's never the built-in Administrator's RID.
        Assert.EndsWith("-4294967796", standIn, StringComparison.Ordinal);
        Assert.True(AccountPolicy.CanSignIn(new DirectoryAccount(standIn, "ann", "ann@example.test", "Ann", "uid=ann,dc=example,dc=test", IsEnabled: true)));
        Assert.Equal(standIn, AdminTarget.Parse(standIn)?.Sid);
    }

    [Theory]
    [InlineData("cn=Ann,dc=example,dc=test#'0101'B", "cn=Ann,dc=example,dc=test")]
    [InlineData("cn=Team #2,dc=example,dc=test", "cn=Team #2,dc=example,dc=test")]
    [InlineData("cn=\\#hash,dc=example,dc=test", "cn=\\#hash,dc=example,dc=test")]
    public void Only_a_final_unique_identifier_is_cut_from_a_uniqueMember(string value, string member) =>
        Assert.Equal(member, LdapDirectory.WithoutUniqueId(value));

    [Theory]
    [InlineData("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 773, v4563", "773")]
    [InlineData("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563", "52e")]
    [InlineData("Invalid credentials", null)]
    public void Active_Directory_bind_errors_say_why_in_their_data_code(string message, string? code) =>
        Assert.Equal(code, LdapDirectory.BindDataCode(message));

    [Fact]
    public void Server_certificates_must_name_the_server_and_chain_to_the_configured_CA()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ca = CreateCa("CN=Home CA", caKey);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherCa = CreateCa("CN=Someone Else", otherKey);
        using var server = Issue(ca, caKey, "dc1.example.test");
        using var stranger = Issue(otherCa, otherKey, "dc1.example.test");

        var trusting = new LdapServerCertificate("dc1.example.test", [ca]);
        var wrongName = new LdapServerCertificate("dc2.example.test", [ca]);
        var systemOnly = new LdapServerCertificate("dc1.example.test", customRoots: null);

        Assert.Null(trusting.Check(server, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.Contains("doesn't chain to the configured CA", trusting.Check(stranger, null, SslPolicyErrors.RemoteCertificateChainErrors), StringComparison.Ordinal);
        Assert.Contains("isn't issued for dc2.example.test", wrongName.Check(server, null, SslPolicyErrors.None), StringComparison.Ordinal);
        Assert.False(systemOnly.Validate(server, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.True(systemOnly.Validate(server, null, SslPolicyErrors.None));
        Assert.False(trusting.Validate(null, null, SslPolicyErrors.RemoteCertificateNotAvailable));
    }

    [Fact]
    public void The_password_file_gives_one_line_and_never_its_content_in_errors()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, "password");
        var file = new BindPasswordFile(path);

        var missing = file.Problem();
        File.WriteAllText(path, "s3cret-Value\r\n");
        var read = file.Read();
        File.WriteAllText(path, "\n");
        var empty = file.Problem();
        File.WriteAllText(path, "s3cret-Value\nsecond line");
        var twoLines = file.Problem();

        Assert.Contains("doesn't exist", missing, StringComparison.Ordinal);
        Assert.Equal("s3cret-Value", read);
        Assert.Contains("is empty", empty, StringComparison.Ordinal);
        Assert.Contains("more than one line", twoLines, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret", twoLines, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ldap://dc1.example.com", "DC=example,DC=com", "CN=svc,DC=example,DC=com", "server's name")]
    [InlineData("dc1.example.com", "example.com", "CN=svc,DC=example,DC=com", "base DN")]
    [InlineData("dc1.example.com", "DC=example,DC=com", "svc@example.com", "service account")]
    [InlineData("192.168.010.5", "DC=example,DC=com", "CN=svc,DC=example,DC=com", "server's name")]
    public void Connection_settings_that_cant_work_say_why(string server, string baseDn, string bindDn, string problem)
    {
        var settings = new LdapConnectionSettings { Server = server, BaseDn = baseDn, BindDn = bindDn };

        Assert.Contains(settings.Problems(), text => text.Contains(problem, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("BindPassword", "secret", "only comes from the file")]
    [InlineData("Security", "0", "must be")]
    [InlineData("Security", "None", "must be")]
    [InlineData("Servr", "dc1.example.test", "isn't a direct LDAP setting")]
    public void Settings_from_the_environment_are_read_strictly(string key, string value, string problem)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Ship:Ldap:Server"] = "dc1.example.test",
            ["Ship:Ldap:BaseDn"] = "DC=example,DC=test",
            ["Ship:Ldap:BindDn"] = "CN=svc,DC=example,DC=test",
            [$"Ship:Ldap:{key}"] = value,
        }).Build();
        using var folder = new TempDirectory();

        var store = new LdapModeStore(folder.Path, configuration);

        Assert.Null(store.Current);
        Assert.True(store.IsConfigured);
        Assert.Contains(problem, store.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void Setup_saves_settings_that_read_back_and_refuses_unknown_ones()
    {
        using var folder = new TempDirectory();
        var empty = new ConfigurationBuilder().Build();
        var settings = new LdapConnectionSettings
        {
            Flavor = DirectoryFlavor.OpenLdap,
            Server = "ldap.example.test",
            Security = LdapSecurity.StartTls,
            BaseDn = "dc=example,dc=test",
            BindDn = "uid=svc,dc=example,dc=test",
        };

        new LdapModeStore(folder.Path, empty).Save(settings);
        var reloaded = new LdapModeStore(folder.Path, empty).Current;
        File.WriteAllText(Path.Combine(folder.Path, LdapModeStore.FileName), """{ "server": "ldap.example.test", "bindPassword": "x" }""");
        var withPassword = new LdapModeStore(folder.Path, empty);

        Assert.Equal(settings, reloaded);
        Assert.Equal(389, reloaded!.EffectivePort);
        Assert.Null(withPassword.Current);
        Assert.NotNull(withPassword.Problem);
    }

    [Fact]
    public void The_password_modify_request_is_the_RFC_3062_sequence()
    {
        var value = LdapAsn.PasswordModify("uid=a", "old", "new");

        Assert.Equal(
            [0x30, 0x11, 0x80, 0x05, .. "uid=a"u8, 0x81, 0x03, .. "old"u8, 0x82, 0x03, .. "new"u8],
            value);
        Assert.Equal("abc"u8.ToArray(), LdapAsn.PagedResultsCookie(LdapAsn.PagedResults(0, "abc"u8)));
    }

    private static X509Certificate2 CreateCa(string name, ECDsa key)
    {
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private static X509Certificate2 Issue(X509Certificate2 ca, ECDsa caKey, string host)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        using var signed = request.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(30), [1, 2, 3, 4]);
        return X509CertificateLoader.LoadCertificate(signed.RawData);
    }
}
