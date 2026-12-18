using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Authenticator;

/// <summary>Where authenticator secrets and recovery codes are kept (<see cref="AuthenticatorPolicy.Storage"/>).</summary>
public enum AuthenticatorStorage
{
    /// <summary>Encrypted files on the domain controller the broker runs on, one per user, readable only by SYSTEM and Administrators.</summary>
    [Display(Name = "Encrypted files on the domain controller")]
    BrokerFiles,

    /// <summary>An attribute on the user (<see cref="AuthenticatorPolicy.Attribute"/>), encrypted by the broker, or in PWM's format.</summary>
    [Display(Name = "An attribute on the user")]
    DirectoryAttribute,
}
