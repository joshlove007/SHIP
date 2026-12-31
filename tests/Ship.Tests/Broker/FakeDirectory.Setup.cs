using Ship.Broker.Core;
using Ship.Broker.Core.Setup;

namespace Ship.Tests.Broker;

// Finishing setup: who counts as a domain administrator, with group membership from the admin console's GroupMembers.
internal sealed partial class FakeDirectory : ISetupDirectory
{
    /// <summary>SIDs whose token holds BUILTIN\Administrators (jordan.langley to start with).</summary>
    public HashSet<string> DomainAdministrators { get; } = new(StringComparer.OrdinalIgnoreCase) { Jordan.Sid };

    /// <summary>When set, setup's check answers this (for example <see cref="SetupAdministrator.NotSupported"/>).</summary>
    public SetupAdministrator? SetupAdministratorOverride { get; set; }

    /// <summary>When set, setup's check throws, as when the DC can't be asked.</summary>
    public bool SetupCheckFails { get; set; }

    /// <summary>Runs during setup's check, so a test can change policy.json while it's in progress.</summary>
    public Action? DuringSetupCheck { get; set; }

    /// <summary>What the domain calls its Domain Admins group (RID 512); null when there's none.</summary>
    public string? DomainAdminsName { get; set; } = "Domain Admins";

    public Task<string?> DomainAdminsGroupAsync(DirectoryAccount account, CancellationToken cancellationToken) => Task.FromResult(DomainAdminsName);

    public Task<SetupCallerCheck> CheckCallerAsync(DirectoryAccount account, string? group, CancellationToken cancellationToken)
    {
        DuringSetupCheck?.Invoke();
        if (SetupCheckFails)
        {
            throw new InvalidOperationException("The DC couldn't be reached.");
        }

        var administrator = SetupAdministratorOverride ?? (DomainAdministrators.Contains(account.Sid) ? SetupAdministrator.Yes : SetupAdministrator.No);
        var membership = group is null ? SetupGroupMembership.NotAsked
            : !GroupMembers.TryGetValue(group, out var members) ? SetupGroupMembership.NotFound
            : members.Contains(account.Sid) ? SetupGroupMembership.Yes
            : SetupGroupMembership.No;
        return Task.FromResult(new SetupCallerCheck(administrator, membership));
    }
}
