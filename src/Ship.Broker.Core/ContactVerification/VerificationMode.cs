using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>Whether a new recovery email has to be confirmed with a code before it's used.</summary>
public enum VerificationMode
{
    [Display(Name = "Off", Description = "The address is saved as typed.")]
    Off,

    [Display(Name = "Required", Description = "A code is emailed to the address, and it's saved only once the code is entered.")]
    Required,
}
