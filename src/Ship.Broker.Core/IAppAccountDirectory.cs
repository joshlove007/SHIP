namespace Ship.Broker.Core;

/// <summary>Finds the app accounts OU and group with the broker's own rights, for <see cref="AppAccountRecords"/>.</summary>
public interface IAppAccountDirectory
{
    /// <summary>The DN of the object with this objectGUID as it is now, or null when there's no such object.</summary>
    Task<string?> FindDnAsync(Guid id, CancellationToken cancellationToken);

    /// <summary>The objectGUID of the <c>SHIP Apps</c> OU at the top of the domain (never one deeper), or null.</summary>
    Task<Guid?> FindOuAsync(CancellationToken cancellationToken);

    /// <summary>The objectGUID of the <c>SHIP App Readers</c> group directly inside the OU <paramref name="ou"/>, or null.</summary>
    Task<Guid?> FindGroupAsync(Guid ou, CancellationToken cancellationToken);
}
