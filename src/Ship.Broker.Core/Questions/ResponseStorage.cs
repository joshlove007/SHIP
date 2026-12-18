using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Questions;

/// <summary>Where security answers are kept.</summary>
public enum ResponseStorage
{
    /// <summary>An attribute on the user in Active Directory (<see cref="SecurityQuestionsPolicy.Attribute"/>), where PWM keeps them.</summary>
    [Display(Name = "An attribute on the user")]
    DirectoryAttribute,

    /// <summary>
    /// Encrypted files, one per user: on the domain controller the broker runs on, readable only by SYSTEM and Administrators,
    /// or in direct LDAP mode in the portal's key folder, readable only by the app.
    /// </summary>
    [Display(Name = "Encrypted files kept by SHIP")]
    BrokerFiles,
}
