namespace Ship.Broker.Core.Profile;

/// <summary>New value for one attribute. Both values null means clear it.</summary>
public sealed record AttributeChange(string Attribute, string? Text = null, byte[]? Binary = null)
{
    public bool Clears => Text is null && Binary is null;

    // Values are personal data (and photos are large); log lines get the attribute name only.
    public override string ToString() => Attribute;
}
