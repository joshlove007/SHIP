using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Questions;

/// <summary>Where security answers are kept.</summary>
public enum ResponseStorage
{
    /// <summary>An attribute on the user in Active Directory (<see cref="SecurityQuestionsPolicy.Attribute"/>), where PWM keeps them.</summary>
    [Display(Name = "An attribute on the user")]
    DirectoryAttribute,

    /// <summary>Encrypted files on the domain controller the broker runs on, one per user, readable only by SYSTEM and Administrators.</summary>
    [Display(Name = "Encrypted files on the domain controller")]
    BrokerFiles,
}
