using Ship.Broker.Core.Queries;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Expires a computer's LAPS password as the admin, for the LAPS tab's Expire now (<see cref="AdminLapsExpireOperation"/>)
/// and the bulk action (<see cref="ILapsPasswordExpiry"/>): sets the LAPS expiry (Windows LAPS, legacy LAPS, or both when
/// both manage the computer) to now, so the computer sets a new password the next time it checks, as
/// Set-LapsADPasswordExpirationTime does. The exact value read is removed and the new one added in one modify, so a rotation
/// that happened meanwhile is never undone; it's read and tried again instead. The callers check the admin, the computer
/// and the recent sign-in first; this only changes the expiry and records it (event 7302).
/// </summary>
public sealed class AdminLapsExpiry(AdminSecretGate secrets) : ILapsPasswordExpiry
{
    private const int Attempts = 3;

    /// <summary>What was expired, or why not.</summary>
    /// <param name="Outcome">What Active Directory said; null when LAPS doesn't manage the computer (no expiry set, or the admin can't read it).</param>
    /// <param name="Which">"Windows LAPS", "legacy LAPS" or both.</param>
    /// <param name="Name">The computer's sAMAccountName or name, for the event log.</param>
    public sealed record Result(AdminChangeOutcome? Outcome, string Which, string Name);

    private IReadOnlyList<string> Attributes => secrets.Objects.Rules.Without(["objectGUID", "name", "sAMAccountName", AdminSecretText.WindowsLapsExpiry, AdminSecretText.LegacyLapsExpiry]);

    /// <summary>Sets the expiry to now, trying again when the computer rotated its password meanwhile.</summary>
    public async Task<Result> ExpireAsync(DirectoryAccount admin, Guid computer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        for (var attempt = 1; ; attempt++)
        {
            var entry = await secrets.Objects.ReadInDomainAsync(admin, AdminTarget.FromGuid(computer), Attributes, 1, cancellationToken);
            var name = entry?.Text("sAMAccountName") ?? entry?.Text("name") ?? computer.ToString("D");
            var now = AdminSecretGate.FileTimeValue(secrets.Now);
            var changes = new[] { AdminSecretText.WindowsLapsExpiry, AdminSecretText.LegacyLapsExpiry }
                .Where(attribute => entry?.Raw(attribute) is [_])
                .Select(attribute => new AdminModification(attribute, [entry!.Raw(attribute)[0]], [now]))
                .ToList();
            var which = string.Join(" and ", changes.Select(change => change.Name == AdminSecretText.WindowsLapsExpiry ? "Windows LAPS" : "legacy LAPS"));
            if (changes.Count == 0)
            {
                return new Result(null, which, name);
            }

            var outcome = await secrets.Objects.Directory.ModifyAsync(admin, computer, changes, permissive: false, cancellationToken);
            if (outcome == AdminChangeOutcome.Conflict && attempt < Attempts)
            {
                continue;
            }

            if (outcome == AdminChangeOutcome.Done)
            {
                secrets.LapsExpired(admin.SamAccountName, $"{name} ({computer:D})", which);
            }

            return new Result(outcome, which, name);
        }
    }

    public async Task<bool> IsManagedAsync(DirectoryAccount admin, Guid computer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var entry = await secrets.Objects.ReadInDomainAsync(admin, AdminTarget.FromGuid(computer), Attributes, 1, cancellationToken);
        return entry is not null && (entry.Raw(AdminSecretText.WindowsLapsExpiry) is [_] || entry.Raw(AdminSecretText.LegacyLapsExpiry) is [_]);
    }

    async Task<AdminChangeOutcome> ILapsPasswordExpiry.ExpireAsync(DirectoryAccount admin, Guid computer, CancellationToken cancellationToken) =>
        // No expiry anymore since the preview checked: it changed meanwhile.
        (await ExpireAsync(admin, computer, cancellationToken)).Outcome ?? AdminChangeOutcome.Conflict;
}
