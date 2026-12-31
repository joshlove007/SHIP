namespace Ship.Broker.Core.Settings;

/// <summary>
/// A setting SHIP used to have. policy.json may still name it, so it's accepted rather than refused as a typo; nothing reads
/// it, Settings doesn't show it, and the next save of its section drops it.
/// </summary>
[AttributeUsage(AttributeTargets.Property)]
internal sealed class RetiredSettingAttribute : Attribute;
