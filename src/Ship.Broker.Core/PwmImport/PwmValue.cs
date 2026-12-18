namespace Ship.Broker.Core.PwmImport;

/// <summary>One <c>&lt;value&gt;</c> of a PWM setting or locale bundle.</summary>
/// <param name="Locale">The value's locale; empty for the default one.</param>
public sealed record PwmValue(string Text, string Locale);
