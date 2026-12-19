using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminDelegation;

namespace Ship.Tests.Broker;

// Permissions and delegation over the small domain tree of FakeDirectory.AdminObjects: each object's owner and DACL as a
// security descriptor (built on first use like a fresh AD object's, or set by a test), the schema GUIDs and extended rights
// of a real forest, and tokenGroups worked out from group membership.
internal sealed partial class FakeDirectory : IAdminDelegationDirectory
{
    public static readonly Guid UserClass = new("bf967aba-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid GroupClass = new("bf967a9c-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid ComputerClass = new("bf967a86-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid ResetPasswordRight = new("00299570-246d-11d0-a768-00aa006e0529");
    public static readonly Guid PwdLastSetAttribute = new("bf967a0a-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid MemberAttribute = new("bf9679c0-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid ReplicationGetChangesAll = new("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid PersonalInformationSet = new("77b5b886-944a-11d1-aebd-0000f80367c1");
    public static readonly Guid PrivateInformationSet = new("91e647de-d96f-4b70-9557-d63ff4f3ccd8");
    public static readonly Guid PublicInformationSet = new("e48d0154-bcf8-11d1-8702-00c04fb96050");

    private readonly Dictionary<Guid, byte[]> _descriptors = [];

    /// <summary>Objects whose permissions admins can't read.</summary>
    public HashSet<Guid> UnreadablePermissions { get; } = [];

    /// <summary>Principals whose tokenGroups admins can't read.</summary>
    public HashSet<Guid> UnreadableTokenGroups { get; } = [];

    /// <summary>Every permissions write: "permissions target by admin-sam".</summary>
    public List<string> PermissionWrites { get; } = [];

    /// <summary>Runs once, just before the next permissions write compares, like a change someone else makes in between.</summary>
    public Action? BeforeNextPermissionWrite { get; set; }

    /// <summary>When set, the next permissions write returns this instead of being applied.</summary>
    public AdminChangeOutcome? NextPermissionOutcome { get; set; }

    /// <summary>Runs once, right after the next permissions write lands and before it's read back, like AD rewriting an entry.</summary>
    public Action? AfterNextPermissionWrite { get; set; }

    public int AccessNameReads { get; private set; }

    /// <summary>Leaves Windows LAPS and legacy LAPS out of the schema.</summary>
    public bool WithoutLaps { get; set; }

    public AccessNames AccessNames => new(
        [
            new("user", UserClass), new("group", GroupClass), new("computer", ComputerClass),
            new("organizationalUnit", new("bf967aa5-0de6-11d0-a285-00aa003049e2")), new("contact", new("5cb41ed0-0e4c-11d0-a286-00aa003049e2")),
            new("inetOrgPerson", new("4828cc14-1437-45bc-9b07-ad6f015e5f28")), new("msFVE-RecoveryInformation", new("ea715d30-8f53-40d0-bd1e-6109186d782c")),
        ],
        [
            new("pwdLastSet", PwdLastSetAttribute, new("4c164200-20c0-11d0-a768-00aa006e0529")),
            new("lockoutTime", new("28630ebf-41d5-11d1-a9c1-0000f80367c1")),
            new("logonHours", new("bf9679ab-0de6-11d0-a285-00aa003049e2"), new("5f202010-79a5-11d0-9020-00c04fc2d4cf")),
            new("lastLogonTimestamp", new("c0e20a04-0e5a-4ff3-9482-5efeaecd7060"), new("5f202010-79a5-11d0-9020-00c04fc2d4cf")),
            new("member", MemberAttribute, new("bc0ac240-79a9-11d0-9020-00c04fc2d4cf")),
            new("userAccountControl", new("bf967a68-0de6-11d0-a285-00aa003049e2"), new("4c164200-20c0-11d0-a768-00aa006e0529")),
            new("telephoneNumber", new("bf967a49-0de6-11d0-a285-00aa003049e2"), PersonalInformationSet),
            new("description", new("bf967950-0de6-11d0-a285-00aa003049e2")),
            new("pwmResponseSet", new("3f2a7b9e-6c1d-4e8a-9b5f-0a1c2d3e4f50")),
            new("msDS-GroupMSAMembership", new("888eedd6-ce04-df40-b462-b8a50e41ba38")),
            new("servicePrincipalName", new("f3a64788-5306-11d1-a9c5-0000f80367c1"), PublicInformationSet),
            new("unicodePwd", new("bf9679e1-0de6-11d0-a285-00aa003049e2")),
            new("msPKIDPAPIMasterKeys", new("b3f93023-9239-4f7c-b99c-6745d87adbc2"), PrivateInformationSet),
            new("msFVE-RecoveryPassword", new("43061ac1-c8ad-4ccc-b785-2bfac20fc60a")),
            new("msFVE-KeyPackage", new("1fd55ea8-88a7-47dc-8129-0daa97186a54")),
            .. WithoutLaps ? Array.Empty<SchemaName>() :
            [
                new("msLAPS-Password", new("e362ed86-b728-0842-b27d-2dea7a9df218")),
                new("msLAPS-EncryptedPassword", new("d6dc0fe4-9b77-4c5e-a1d0-1a2b3c4d5e6f")),
                new("ms-Mcs-AdmPwd", new("a7b2c3d4-1111-2222-3333-444455556666")),
            ],
        ],
        [
            new("User-Force-Change-Password", "Reset Password", ResetPasswordRight, 0x100),
            new("User-Change-Password", "Change Password", ChangePasswordRights.ChangePassword, 0x100),
            new("DS-Replication-Get-Changes", "Replicating Directory Changes", new("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"), 0x100),
            new("DS-Replication-Get-Changes-All", "Replicating Directory Changes All", ReplicationGetChangesAll, 0x100),
            new("User-Account-Restrictions", "Account Restrictions", new("4c164200-20c0-11d0-a768-00aa006e0529"), 0x30),
            new("Personal-Information", "Personal Information", PersonalInformationSet, 0x30),
            new("User-Logon", "Logon Information", new("5f202010-79a5-11d0-9020-00c04fc2d4cf"), 0x30),
            new("Private-Information", "Private Information", PrivateInformationSet, 0x30),
            new("Public-Information", "Public Information", PublicInformationSet, 0x30),
            new("Membership", "Group Membership", new("bc0ac240-79a9-11d0-9020-00c04fc2d4cf"), 0x30),
            new("Validated-DNS-Host-Name", "Validated write to DNS host name", new("72e39547-7b18-11d1-adef-00c04fd8d5cd"), 0x8),
            new("Validated-SPN", "Validated write to service principal name", new("f3a64788-5306-11d1-a9c5-0000f80367c1"), 0x8),
        ]);

    /// <summary>The object's owner and DACL as stored (a default one on first use).</summary>
    public SecurityDescriptorData Permissions(Guid id) => SecurityDescriptorData.Parse(Descriptor(id));

    /// <summary>Replaces an object's owner and DACL.</summary>
    public void SetPermissions(Guid id, string owner, params AccessEntry[] entries) =>
        _descriptors[id] = SecurityDescriptorData.Build(0, owner, entries);

    /// <summary>Replaces an object's owner and DACL, with DACL flags (such as inheritance blocked).</summary>
    public void SetPermissions(Guid id, ushort control, string owner, params AccessEntry[] entries) =>
        _descriptors[id] = SecurityDescriptorData.Build(control, owner, entries);

    /// <summary>
    /// The DACL a new OU gets in a fresh domain, roughly: Domain Admins and SYSTEM full control, Authenticated Users read,
    /// then Enterprise Admins' full control inherited from the domain. Protected OUs deny Everyone deleting them first.
    /// </summary>
    public AccessEntry[] DefaultEntries(Guid id)
    {
        var entries = new List<AccessEntry>();
        if (_objects.FirstOrDefault(item => item.Id == id)?.ProtectedFromDeletion == true)
        {
            entries.Add(Deny(SecurityIdentifiers.Everyone, AccessRights.Delete | AccessRights.DeleteTree, 0));
        }

        entries.Add(AccessEntry.Allow(DomainSid + "-512", AccessRights.FullControl, 0));
        entries.Add(AccessEntry.Allow(SecurityIdentifiers.LocalSystem, AccessRights.FullControl, 0));
        entries.Add(AccessEntry.Allow(SecurityIdentifiers.AuthenticatedUsers, AccessRights.Read, 0));
        entries.Add(AccessEntry.Allow(DomainSid + "-519", AccessRights.FullControl, AccessEntry.ContainerInherit | AccessEntry.Inherited));
        return [.. entries];
    }

    public static AccessEntry Deny(string sid, int mask, byte flags, Guid? objectType = null)
    {
        var allow = AccessEntry.Allow(sid, mask, flags, objectType);
        return allow with { Type = objectType is null ? AccessEntry.AccessDenied : AccessEntry.AccessDeniedObject, Raw = null };
    }

    public static AccessEntry Inherited(AccessEntry entry) => entry with { Flags = (byte)(entry.Flags | AccessEntry.Inherited), Raw = null };

    Task<byte[]?> IAdminDelegationDirectory.ReadSecurityAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken)
    {
        AdminCalls.Add($"read permissions {target} by {admin.SamAccountName}");
        return Task.FromResult(UnreadablePermissions.Contains(target) || _objects.All(item => item.Id != target) ? null : Descriptor(target));
    }

    Task<AdminChangeOutcome> IAdminDelegationDirectory.WriteDaclAsync(DirectoryAccount admin, Guid target, SecurityDescriptorData expected, byte[] descriptor, CancellationToken cancellationToken)
    {
        PermissionWrites.Add($"permissions {target} by {admin.SamAccountName}");
        if (BeforeNextPermissionWrite is { } meanwhile)
        {
            BeforeNextPermissionWrite = null;
            meanwhile();
        }

        if (NextPermissionOutcome is { } forced)
        {
            NextPermissionOutcome = null;
            return Task.FromResult(forced);
        }

        if (_objects.All(item => item.Id != target))
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        var current = Permissions(target);
        if (!expected.SameDacl(current))
        {
            return Task.FromResult(AdminChangeOutcome.Conflict);
        }

        // Only the DACL is written (the SD flags control): the owner stays.
        var written = SecurityDescriptorData.Parse(descriptor);
        _descriptors[target] = SecurityDescriptorData.Build(written.Control, current.Owner, written.Entries);
        if (AfterNextPermissionWrite is { } rewrite)
        {
            AfterNextPermissionWrite = null;
            rewrite();
        }

        // Read back like DaclWrite: the object's own entries must be what was written.
        return Task.FromResult(DaclWrite.SameOwnEntries(Descriptor(target), descriptor) ? AdminChangeOutcome.Done : AdminChangeOutcome.Unverified);
    }

    Task<AccessNames> IAdminDelegationDirectory.ReadAccessNamesAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        AccessNameReads++;
        return Task.FromResult(AccessNames);
    }

    Task<IReadOnlyList<string>?> IAdminDelegationDirectory.ReadTokenGroupsAsync(DirectoryAccount admin, Guid principal, CancellationToken cancellationToken)
    {
        if (UnreadableTokenGroups.Contains(principal) || _objects.FirstOrDefault(item => item.Id == principal) is not { } found)
        {
            return Task.FromResult<IReadOnlyList<string>?>(null);
        }

        var sids = new List<string>();
        if (found.Text("primaryGroupID") is { } primary)
        {
            sids.Add($"{DomainSid}-{primary}");
        }

        var pending = new Queue<string>([found.DistinguishedName]);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (pending.TryDequeue(out var dn))
        {
            foreach (var group in _objects.Where(item => item.Values.GetValueOrDefault("member")?.Contains(dn, StringComparer.OrdinalIgnoreCase) == true))
            {
                if (seen.Add(group.DistinguishedName))
                {
                    pending.Enqueue(group.DistinguishedName);
                    if (group.Text("objectSid") is { } sid)
                    {
                        sids.Add(sid);
                    }
                }
            }
        }

        return Task.FromResult<IReadOnlyList<string>?>(sids);
    }

    private byte[] Descriptor(Guid id)
    {
        if (!_descriptors.TryGetValue(id, out var descriptor))
        {
            _descriptors[id] = descriptor = SecurityDescriptorData.Build(0, DomainSid + "-512", DefaultEntries(id));
        }

        return descriptor;
    }
}
