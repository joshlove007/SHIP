namespace Ship.Broker.Core.PwmImport;

/// <summary>Text an admin changed in one of PWM's display bundles, such as the application title.</summary>
public sealed record PwmLocaleBundle(string Bundle, string Key, IReadOnlyList<PwmValue> Values);
