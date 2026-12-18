using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Authenticator;

/// <summary>Where authenticator secrets and recovery codes are kept (<see cref="AuthenticatorPolicy.Storage"/>).</summary>
public enum AuthenticatorStorage
{
    /// <summary>
    /// Encrypted files, one per user: on the domain controller the broker runs on, readable only by SYSTEM and Administrators,
    /// or in direct LDAP mode in the portal's key folder, readable only by the app.
    /// </summary>
    [Display(Name = "Encrypted files kept by SHIP")]
    BrokerFiles,

    /// <summary>An attribute on the user (<see cref="AuthenticatorPolicy.Attribute"/>), encrypted by the broker, or in PWM's format.</summary>
    [Display(Name = "An attribute on the user")]
    DirectoryAttribute,
}
