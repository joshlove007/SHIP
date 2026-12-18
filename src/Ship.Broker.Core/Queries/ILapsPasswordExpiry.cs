using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// Where the LAPS feature plugs into bulk actions (<see cref="AdminLapsExpiry"/>, the same code as the LAPS tab's Expire
/// now). When nothing registers it, "Expire the LAPS password" is refused.
/// </summary>
public interface ILapsPasswordExpiry
{
    /// <summary>Whether LAPS (Windows or legacy) manages the computer's password: an expiry is set and the admin can read it.</summary>
    Task<bool> IsManagedAsync(DirectoryAccount admin, Guid computer, CancellationToken cancellationToken);

    /// <summary>
    /// Makes LAPS set a new password for the computer at its next check, as the admin, and records it (event 7302).
    /// <see cref="AdminChangeOutcome.Conflict"/> when it changed, or stopped being managed, since it was read: the caller
    /// reads it and checks it again before trying again.
    /// </summary>
    Task<AdminChangeOutcome> ExpireAsync(DirectoryAccount admin, Guid computer, CancellationToken cancellationToken);
}
