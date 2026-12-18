using Ship.Channel;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// A value in the attribute editor. <see cref="Text"/> is what the broker gets: the value as shown for values already
/// there (a DN for DN values), and the objectGUID for a DN value picked in the editor. <see cref="Display"/> is how it reads.
/// </summary>
public sealed record DraftValue(string Text, Guid? Link = null, string? Display = null)
{
    public static DraftValue From(AdminAttributeValue value) => new(value.Text, value.Link);
}

/// <summary>An attribute's values as the admin left them in the editor, not applied yet.</summary>
public sealed record AttributeDraft(AdminAttributeRow Attribute, IReadOnlyList<DraftValue> Values)
{
    public IReadOnlyList<DraftValue> Removed =>
        [.. Attribute.Values.Where(old => !Values.Any(value => value.Text == old.Text)).Select(DraftValue.From)];

    public IReadOnlyList<DraftValue> Added =>
        [.. Values.Where(value => !Attribute.Values.Any(old => old.Text == value.Text))];

    public bool Changes => Removed.Count + Added.Count > 0;

    public AdminAttributeEdit ToEdit() => new(Attribute.Name, [.. Removed.Select(value => value.Text)], [.. Added.Select(value => value.Text)]);

    /// <summary>How a value reads in the review: a DN's name, otherwise the value.</summary>
    public string Show(DraftValue value) =>
        value.Display ?? (Attribute.Syntax == AdminAttributeSyntax.DistinguishedName ? AdminObjectUi.DnName(value.Text) : value.Text);
}
