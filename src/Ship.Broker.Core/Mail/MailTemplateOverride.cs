using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// One email's changed wording in <see cref="MailTemplatesPolicy.Templates"/>. An empty subject or text keeps SHIP's own for
/// that part. Only the email's own placeholders may be used, and code emails must include <c>{Code}</c>.
/// </summary>
public sealed class MailTemplateOverride : IValidatableObject
{
    /// <summary>Which email. Default: the password reset code.</summary>
    [Display(Name = "Email", Order = 1)]
    public MailTemplateKind Mail { get; set; }

    /// <summary>The subject, with placeholders. Default: none (SHIP's own).</summary>
    [Display(Name = "Subject", Description = "Leave it empty for SHIP's own.", Order = 2)]
    [MaxLength(MailTemplates.MaxSubjectLength)]
    public string? Subject { get; set; }

    /// <summary>The text, with placeholders; a blank line starts a new paragraph. Default: none (SHIP's own).</summary>
    [Display(Name = "Text", Description = "Leave it empty for SHIP's own. A blank line starts a new paragraph.", Order = 3)]
    [SettingEditor(SettingEditor.MultilineText)]
    [MaxLength(MailTemplates.MaxBodyLength)]
    public string? Body { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!Enum.IsDefined(Mail))
        {
            yield return new ValidationResult("Pick one of the emails SHIP sends.", [nameof(Mail)]);
            yield break;
        }

        var template = MailTemplates.Get(Mail);
        if (MailTemplateText.SubjectProblem(template, Subject) is { } subject)
        {
            yield return new ValidationResult(subject, [nameof(Subject)]);
        }

        if (MailTemplateText.BodyProblem(template, Body) is { } body)
        {
            yield return new ValidationResult(body, [nameof(Body)]);
        }
    }
}
