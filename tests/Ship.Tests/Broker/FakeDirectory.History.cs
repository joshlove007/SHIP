namespace Ship.Tests.Broker;

// Attribute history: replication metadata the way Active Directory writes it (msDS-ReplAttributeMetaData and
// msDS-ReplValueMetaData, one small XML document per value), on the fake's objects.
internal sealed partial class FakeDirectory
{
    public const string Dc01Dsa = "CN=NTDS Settings,CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration," + DomainDn;

    public static readonly Guid Dc01Invocation = Guid.Parse("6f9a1c3e-1111-4a2b-9c3d-000000000001");

    private static readonly DateTimeOffset NeverDeleted = new(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>One msDS-ReplAttributeMetaData value, with the NUL Active Directory ends it with.</summary>
    public static string AttributeMetadata(string name, long version, DateTimeOffset changed, string dsa = Dc01Dsa) => $"""
        <DS_REPL_ATTR_META_DATA>
        	<pszAttributeName>{name}</pszAttributeName>
        	<dwVersion>{version}</dwVersion>
        	<ftimeLastOriginatingChange>{Time(changed)}</ftimeLastOriginatingChange>
        	<uuidLastOriginatingDsaInvocationID>{Dc01Invocation}</uuidLastOriginatingDsaInvocationID>
        	<usnOriginatingChange>12345</usnOriginatingChange>
        	<usnLocalChange>12345</usnLocalChange>
        	<pszLastOriginatingDsaDN>{dsa}</pszLastOriginatingDsaDN>
        </DS_REPL_ATTR_META_DATA>
        """ + "\0";

    /// <summary>One msDS-ReplValueMetaData value: <paramref name="dn"/> is XML text, so an extended DN's brackets are escaped.</summary>
    public static string ValueMetadata(string name, string dn, long version, DateTimeOffset created, DateTimeOffset? deleted, DateTimeOffset changed, string dsa = Dc01Dsa) => $"""
        <DS_REPL_VALUE_META_DATA>
        	<pszAttributeName>{name}</pszAttributeName>
        	<pszObjectDn>{System.Security.SecurityElement.Escape(dn)}</pszObjectDn>
        	<cbData>0</cbData>
        	<pbData></pbData>
        	<ftimeDeleted>{Time(deleted ?? NeverDeleted)}</ftimeDeleted>
        	<ftimeCreated>{Time(created)}</ftimeCreated>
        	<dwVersion>{version}</dwVersion>
        	<ftimeLastOriginatingChange>{Time(changed)}</ftimeLastOriginatingChange>
        	<uuidLastOriginatingDsaInvocationID>{Dc01Invocation}</uuidLastOriginatingDsaInvocationID>
        	<usnOriginatingChange>222</usnOriginatingChange>
        	<usnLocalChange>222</usnLocalChange>
        	<pszLastOriginatingDsaDN>{dsa}</pszLastOriginatingDsaDN>
        </DS_REPL_VALUE_META_DATA>
        """ + "\0";

    /// <summary>For the dev harness: Ann's attributes (a password change and a LAPS-style secret among them) and the Staff group's members.</summary>
    public void AddHistorySamples(DateTimeOffset now)
    {
        Object(Ann.Summary.Id).Values["msDS-ReplAttributeMetaData"] =
        [
            AttributeMetadata("whenCreated", 1, now.AddDays(-400)),
            AttributeMetadata("displayName", 2, now.AddDays(-120)),
            AttributeMetadata("description", 4, now.AddDays(-12)),
            AttributeMetadata("title", 3, now.AddDays(-2)),
            AttributeMetadata("unicodePwd", 7, now.AddDays(-9)),
            AttributeMetadata("ntPwdHistory", 7, now.AddDays(-9)),
            AttributeMetadata("supplementalCredentials", 7, now.AddDays(-9)),
            AttributeMetadata("pwmResponseSet", 2, now.AddDays(-60)),
            AttributeMetadata("lockoutTime", 5, now.AddHours(-6),
                "CN=NTDS Settings,CN=DC02,CN=Servers,CN=Branch,CN=Sites,CN=Configuration," + DomainDn),
        ];
        Object(StaffGroupId).Values["msDS-ReplValueMetaData"] =
        [
            ValueMetadata("member", $"<GUID={Ann.Summary.Id:D}>;{Ann.DistinguishedName}", 1, now.AddDays(-300), null, now.AddDays(-300)),
            ValueMetadata("member", $"<GUID={LockedBob.Summary.Id:D}>;{LockedBob.DistinguishedName}", 3, now.AddDays(-200), null, now.AddDays(-4)),
            ValueMetadata("member", $"CN=Carl Left\\0ADEL:aaaaaaaa-0000-4000-8000-000000000001,CN=Deleted Objects,{DomainDn}", 2, now.AddDays(-250), now.AddDays(-20), now.AddDays(-20)),
        ];
    }

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
}
