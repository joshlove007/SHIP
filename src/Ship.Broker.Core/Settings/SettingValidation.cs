using System.Collections;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// Checks a policy object the way the Settings area promises: every DataAnnotations attribute (with plain messages for the
/// usual ones), the shape the editor implies (a distinguished name, an attribute name), nested groups and lists of groups,
/// and <see cref="IValidatableObject"/> for rules between settings.
/// </summary>
internal static partial class SettingValidation
{
    /// <summary>
    /// Everything wrong with <paramref name="target"/> as one message naming each setting ("Section:Setting: why"), or null
    /// when it keeps its rules.
    /// </summary>
    public static string? Problem(string sectionName, IReadOnlyList<SettingDescriptor> settings, object target)
    {
        var errors = Validate(settings, target);
        return errors.Count == 0 ? null : string.Join(" ", Describe(sectionName, errors));
    }

    /// <summary>Each error as "Section:Setting: why".</summary>
    public static IEnumerable<string> Describe(string sectionName, IEnumerable<SettingFieldError> errors) =>
        errors.Select(error => $"{sectionName}{(error.Field.Length == 0 ? string.Empty : ":" + error.Field)}: {error.Message}");

    public static List<SettingFieldError> Validate(IReadOnlyList<SettingDescriptor> settings, object target)
    {
        var errors = new List<SettingFieldError>();
        Validate(settings, target, string.Empty, errors);
        return errors;
    }

    private static void Validate(IReadOnlyList<SettingDescriptor> settings, object target, string prefix, List<SettingFieldError> errors)
    {
        var before = errors.Count;
        foreach (var setting in settings.Where(setting => setting.IsStored))
        {
            var path = SettingValues.Path(prefix, setting.Key);
            var value = setting.Property.GetValue(target);
            var context = new ValidationContext(target) { MemberName = setting.Property.Name, DisplayName = setting.Label };
            var failed = false;
            foreach (var validator in setting.Validators)
            {
                if (Check(validator, value, context) is { } result && result != ValidationResult.Success)
                {
                    errors.Add(new SettingFieldError(path, ReferenceEquals(result, TookTooLong) ? result.ErrorMessage! : Message(validator, setting, result)));
                    failed = true;
                    break;
                }
            }

            if (!failed && EditorProblem(setting, value) is { } problem)
            {
                errors.Add(new SettingFieldError(path, problem));
            }

            switch (setting.Kind)
            {
                case SettingKind.Group when value is not null:
                    Validate(setting.Children, value, path, errors);
                    break;
                case SettingKind.GroupList when value is IEnumerable items:
                    var index = 0;
                    foreach (var item in items)
                    {
                        if (item is not null)
                        {
                            Validate(setting.Children, item, $"{path}[{index}]", errors);
                        }

                        index++;
                    }

                    break;
            }
        }

        // Rules between settings only make sense once each setting is fine on its own.
        if (errors.Count == before && target is IValidatableObject validatable)
        {
            foreach (var result in validatable.Validate(new ValidationContext(target)))
            {
                var members = result.MemberNames.ToList();
                var message = result.ErrorMessage ?? "Check these settings.";
                if (members.Count == 0)
                {
                    errors.Add(new SettingFieldError(prefix, message));
                }

                errors.AddRange(members.Select(member => new SettingFieldError(SettingValues.Path(prefix, member), message)));
            }
        }
    }

    private static readonly ValidationResult TookTooLong = new("This took too long to check. Try again.");

    // A pattern that runs out of time refuses the value rather than failing the whole check (or the broker's start).
    private static ValidationResult? Check(ValidationAttribute validator, object? value, ValidationContext context)
    {
        try
        {
            return validator.GetValidationResult(value, context);
        }
        catch (RegexMatchTimeoutException)
        {
            return TookTooLong;
        }
    }

    // The framework's messages ("The field Accounts per hour must be between 1 and 1000.") read like an error dialog, so the
    // usual attributes get plain ones unless the policy class wrote its own.
    private static string Message(ValidationAttribute validator, SettingDescriptor setting, ValidationResult result)
    {
        if (validator.ErrorMessage is not null || validator.ErrorMessageResourceName is not null)
        {
            return result.ErrorMessage ?? "Check this setting.";
        }

        var isList = setting.Kind is SettingKind.TextList or SettingKind.GroupList;
        return validator switch
        {
            RequiredAttribute => isList ? "Add at least one." : "This setting needs a value.",
            RangeAttribute range => $"Enter a number from {range.Minimum} to {range.Maximum}.",
            StringLengthAttribute length when length.MinimumLength > 0 => $"Use {length.MinimumLength} to {length.MaximumLength} characters.",
            StringLengthAttribute length => $"Use at most {length.MaximumLength} characters.",
            MaxLengthAttribute max => isList ? $"Use at most {max.Length} items." : $"Use at most {max.Length} characters.",
            MinLengthAttribute min => isList ? $"Add at least {min.Length}." : $"Use at least {min.Length} characters.",
            EmailAddressAttribute => "Enter an email address.",
            RegularExpressionAttribute => "This isn't in the expected format.",
            _ => result.ErrorMessage ?? "Check this setting.",
        };
    }

    /// <summary>What the editor promises about the value: a DN is a DN, an attribute name is an attribute name.</summary>
    private static string? EditorProblem(SettingDescriptor setting, object? value)
    {
        IEnumerable<string> texts = value switch
        {
            string text => [text],
            IEnumerable<string> list => list,
            _ => [],
        };

        foreach (var text in texts.Where(text => !string.IsNullOrWhiteSpace(text)))
        {
            switch (setting.Editor)
            {
                case SettingEditorKind.DistinguishedName when !LooksLikeDistinguishedName(text):
                    return $"\"{text}\" isn't a distinguished name, for example OU=People,DC=example,DC=com.";
                case SettingEditorKind.LdapAttribute when !AttributeName().IsMatch(text):
                    return $"\"{text}\" isn't an attribute name, for example mobile.";
                case SettingEditorKind.Group when text.Contains('=', StringComparison.Ordinal) && !LooksLikeDistinguishedName(text):
                    return $"\"{text}\" isn't a group name or a distinguished name.";
                case SettingEditorKind.AppIcon when !Ship.Core.AppTiles.AppTileIcons.IsValid(text):
                    return "Choose a built-in icon, upload an image or use the site's own icon.";
            }
        }

        return null;
    }

    private static bool LooksLikeDistinguishedName(string text) =>
        AdminDirectoryText.SplitRdns(text) is { Count: > 0 } parts && parts.All(part => RelativeName().IsMatch(part));

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]*=.+\z", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex RelativeName();

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();
}
