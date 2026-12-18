using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// Where the Windows LAPS feature plugs into bulk actions: once SHIP manages LAPS, it registers this and "Expire the LAPS
/// password" is offered. Until then the action is refused.
/// </summary>
public interface ILapsPasswordExpiry
{
    /// <summary>Makes Windows LAPS set a new password for the computer at its next check, as the admin.</summary>
    Task<AdminChangeOutcome> ExpireAsync(DirectoryAccount admin, Guid computer, CancellationToken cancellationToken);
}
