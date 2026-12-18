using Ship.Broker.Core.Settings;

namespace Ship.Tests.Broker;

/// <summary>A write-only setting kept in memory, standing in for the DPAPI file the broker uses on a DC.</summary>
internal sealed class FakeSecret(string section, string setting) : ISettingSecret
{
    public string? Value { get; private set; }

    public string Section => section;

    public string Setting => setting;

    public bool IsSet => Value is not null;

    public void Save(string value) => Value = value;

    public void Clear() => Value = null;
}