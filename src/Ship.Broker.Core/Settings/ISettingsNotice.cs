using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>Something an admin should know about a section, shown at the top of its page in Settings.</summary>
public interface ISettingsNotice
{
    string Section { get; }

    /// <summary>The warning to show, or null when there's nothing to say.</summary>
    string? Warning { get; }

    /// <summary>Warnings about single items of a list setting, shown on the item.</summary>
    IReadOnlyList<SettingRowWarning> Rows => [];
}