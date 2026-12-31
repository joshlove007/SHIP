namespace Ship.Broker.Core.Sessions;

/// <summary>
/// A section's own "how recent counts" limit, used while its actions ask every time. Raising it asks less often, so it's
/// treated like any other weakening of "Confirm it's you".
/// </summary>
internal interface IEveryTimeAge
{
    TimeSpan EveryTimeAge { get; set; }
}
