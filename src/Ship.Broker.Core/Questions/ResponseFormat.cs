namespace Ship.Broker.Core.Questions;

public enum ResponseFormat
{
    /// <summary>PWM's (ldapchai's) XML response set, which PWM can read too.</summary>
    Pwm,

    /// <summary>SHIP's own format (<c>ship1#</c>): slow hashes keyed with a secret only the broker has.</summary>
    Ship,
}
