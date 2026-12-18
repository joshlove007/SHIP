using Ship.Channel;

namespace Ship.Portal.Components.Settings;

/// <summary>What every editor on a settings section shares: errors from the broker, pending secrets, and change notices.</summary>
internal sealed class SettingsEditState
{
    public required Func<SettingsDirectoryKind, string?, CancellationToken, Task<IReadOnlyList<SettingsDirectoryEntry>>> SearchAsync { get; init; }

    /// <summary>The broker's messages for settings that need fixing, by path (for example <c>Profiles[0].Name</c>).</summary>
    public Dictionary<string, string> ServerErrors { get; } = new(StringComparer.Ordinal);

    /// <summary>Write-only settings to store (a value) or clear (null) when saving.</summary>
    public Dictionary<string, string?> Secrets { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool Disabled { get; set; }

    private long _suppressSubmitUntil;

    /// <summary>
    /// Whether Enter was just pressed to add an item or pick from a list, so the form's own Enter-to-save shouldn't fire for
    /// it. Browsers don't always submit after such an Enter, so this expires on its own rather than waiting for a submit.
    /// </summary>
    public bool IsSubmitSuppressed => Environment.TickCount64 < _suppressSubmitUntil;

    public void SuppressSubmitBriefly() => _suppressSubmitUntil = Environment.TickCount64 + 500;

    public event Action? Changed;

    public void NotifyChanged(string? path = null)
    {
        if (path is not null)
        {
            ServerErrors.Remove(path);
        }

        Changed?.Invoke();
    }
}
