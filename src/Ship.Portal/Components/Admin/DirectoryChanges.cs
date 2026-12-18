namespace Ship.Portal.Components.Admin;

/// <summary>
/// Tells the admin console's parts, within one circuit, that objects were created, renamed, moved or deleted, so the
/// directory tree beside the page reads its open levels again. Carries no data: listeners read what they show themselves.
/// </summary>
public sealed class DirectoryChanges
{
    public event Action? Changed;

    public void Notify() => Changed?.Invoke();
}
