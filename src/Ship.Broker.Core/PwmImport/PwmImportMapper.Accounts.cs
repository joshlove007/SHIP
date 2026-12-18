using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Registration;
using Ship.Channel;
using Ship.Core.Profile;
using Ship.Core.Registration;

namespace Ship.Broker.Core.PwmImport;

public static partial class PwmImportMapper
{
    // SHIP's registration form is fixed: these are the attributes it fills, with the labels people see.
    private static readonly Dictionary<string, string> RegistrationFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["givenName"] = RegistrationForm.Labels[nameof(RegistrationRequest.GivenName)],
        ["initials"] = RegistrationForm.Labels[nameof(RegistrationRequest.Initials)],
        ["sn"] = RegistrationForm.Labels[nameof(RegistrationRequest.Surname)],
        [ProfileAttributes.RecoveryEmail] = RegistrationForm.Labels[nameof(RegistrationRequest.RecoveryEmail)],
        [ProfileAttributes.Mobile] = RegistrationForm.Labels[nameof(RegistrationRequest.MobilePhone)],
        ["streetAddress"] = RegistrationForm.Labels[nameof(RegistrationRequest.StreetAddress)],
        ["l"] = RegistrationForm.Labels[nameof(RegistrationRequest.City)],
        ["st"] = RegistrationForm.Labels[nameof(RegistrationRequest.State)],
        ["postalCode"] = RegistrationForm.Labels[nameof(RegistrationRequest.PostalCode)],
        ["c"] = RegistrationForm.Labels[nameof(RegistrationRequest.Country)],
    };

    private static void MapRegistration(Context context)
    {
        const string section = RegistrationPolicy.SectionName;
        var (enabled, _) = context.Flag("newUser.enable", RegistrationArea, pwmDefault: false);
        var (verified, _) = context.Flag("newUser.email.verification", RegistrationArea, pwmDefault: true);
        var (texted, _) = context.Flag("newUser.sms.verification", RegistrationArea, pwmDefault: false);
        var (external, _) = context.Flag("newUser.external.verification", RegistrationArea, pwmDefault: false);
        if (enabled is { } on)
        {
            // SHIP checks a registrant's email address the way PWM did (a code sent to it, below), but not a phone number or an
            // outside service, so turning registration on where PWM checked those is the admin's call. A value that can't be
            // read counts as a check.
            var stricter = on && (texted != false || external != false);
            context.Propose(new PwmProposal(section, nameof(RegistrationPolicy.Enabled), on, ["newUser.enable"])
            {
                Note = stricter
                    ? "PWM checked new accounts' phone numbers (or used an outside service) first, and SHIP can't. Turn on Approve new accounts first if someone should look at new accounts."
                    : null,
                Recommended = !stricter,
            });
        }

        // PWM emails new users a code by default; SHIP does the same with the recovery email on its form. Only ever turned
        // on from here: PWM without the check never turns SHIP's off.
        if (verified != false && (enabled is true || context.Has("newUser.email.verification")))
        {
            context.Propose(new PwmProposal(section, nameof(RegistrationPolicy.VerifyRecoveryEmail), nameof(VerificationMode.Required), ["newUser.email.verification"])
            {
                Note = "SHIP emails the code to the recovery email new users enter, and needs mail set up (under Mail) to send it.",
            });
        }

        if (context.Text("newUser.createContext", RegistrationArea)?.Trim() is { } createIn)
        {
            // PWM allows macros (@...@) here; SHIP needs one fixed OU.
            if (createIn.Length <= 512 && !createIn.Contains('@', StringComparison.Ordinal) && SimpleDistinguishedName().IsMatch(createIn) &&
                !createIn.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            {
                context.Propose(section, nameof(RegistrationPolicy.CreateIn), createIn, "newUser.createContext");
                var domain = string.Join('.', createIn.Split(',').Where(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(part => part[3..].ToLowerInvariant()));
                context.Propose(new PwmProposal(section, nameof(RegistrationPolicy.UpnSuffix), domain, ["newUser.createContext"])
                {
                    Note = $"Guessed from the OU's domain: new usernames end in @{domain}. Not picked if SHIP already has a sign-in domain.",
                    OnlyWhenUnset = true,
                });
            }
            else
            {
                context.Note(RegistrationArea, "newUser.createContext", createIn, "This isn't the distinguished name of an OU SHIP can create accounts in. Choose one under Self-registration.");
            }
        }

        if (context.Find("newUser.form", RegistrationArea) is { } form)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var field in FormFields(context, form, RegistrationArea))
            {
                names.Add(field.Name);
                if (field.Type == "password" || field.Name is "userPassword" or "unicodePwd")
                {
                    continue;
                }

                if (RegistrationFields.TryGetValue(field.Name, out var label))
                {
                    context.Note(RegistrationArea, $"{form.Name}: {field.Name}", null, $"SHIP's form asks for it too ({label}).", PwmImportNoteKind.AlreadyMatches);
                }
                else
                {
                    context.Note(RegistrationArea, $"{form.Name}: {field.Name}", null,
                        "SHIP's registration form has a fixed set of fields and this isn't one of them, so SHIP won't ask for it.");
                }
            }

            foreach (var (attribute, label) in RegistrationFields.Where(field => !names.Contains(field.Key)))
            {
                context.Note(RegistrationArea, $"{form.Name}: {attribute}", null, $"SHIP's form also asks for {label}, which PWM didn't. That can't be changed yet.");
            }
        }

        foreach (var (key, check) in new[] { ("newUser.sms.verification", texted), ("newUser.external.verification", external) })
        {
            if (check is true)
            {
                context.Note(RegistrationArea, key, "true", key == "newUser.sms.verification"
                    ? "SHIP doesn't check new accounts' phone numbers yet. Turn on Approve new accounts first if someone should look at new accounts."
                    : "SHIP can't ask an outside service about new accounts. Turn on Approve new accounts first if someone should look at new accounts.");
            }
        }

        foreach (var key in new[] { "newUser.username.definition", "newUser.writeAttributes" })
        {
            if (context.Find(key, RegistrationArea) is { } setting)
            {
                context.Note(RegistrationArea, setting.Name, null, key == "newUser.username.definition"
                    ? "SHIP makes usernames itself (first.last, with a number when it's taken)."
                    : "SHIP sets the new account's attributes itself from the form.");
            }
        }
    }

    private static void MapProfile(Context context)
    {
        const string section = ProfilePolicy.SectionName;
        var (enabled, _) = context.Flag("updateAttributes.enable", ProfileArea, pwmDefault: false);
        if (enabled is false)
        {
            context.Propose(new PwmProposal(section, nameof(ProfilePolicy.EditableAttributes), new JsonArray(), ["updateAttributes.enable"]) { Note = "Profile editing was off in PWM." });
            context.Propose(section, nameof(ProfilePolicy.PhotoEnabled), false, "updateAttributes.enable");
        }

        if (context.Find("updateAttributes.form", ProfileArea) is not { } form)
        {
            if (enabled is true)
            {
                context.Note(ProfileArea, "updateAttributes.form", null,
                    "PWM's sample form was in use (email, title and phone number); SHIP can't let people edit those. Choose what they may edit under Profile editing.");
            }

            return;
        }

        if (enabled is not true)
        {
            return;
        }

        // PWM let only some people edit their profile; SHIP lets everyone who signs in, so that's the admin's call.
        var limited = context.Find("updateAttributes.queryMatch", ProfileArea) is { } who &&
                      context.Json(who, ProfileArea) is var permissions &&
                      (permissions.Count == 0 || permissions.All(permission => PwmJson.Text(permission.Node, "type") != "ldapAllUsers"));
        var limitedNote = limited
            ? "PWM only let some people edit their profile; SHIP lets everyone who signs in (Active Directory's permissions still decide what they can write)."
            : null;
        var editable = new List<string>();
        var photo = false;
        foreach (var field in FormFields(context, form, ProfileArea).Where(field => !field.ReadOnly))
        {
            if (field.Type == "photo" && (string.Equals(field.Name, ProfileAttributes.Photo, StringComparison.OrdinalIgnoreCase) ||
                                          string.Equals(field.Name, ProfileAttributes.Thumbnail, StringComparison.OrdinalIgnoreCase)))
            {
                photo = true;
            }
            else if (field.Type != "photo" && ProfileFields.Find(field.Name) is { } known)
            {
                if (!editable.Contains(known.Attribute, StringComparer.Ordinal))
                {
                    editable.Add(known.Attribute);
                }
            }
            else
            {
                context.Note(ProfileArea, $"{form.Name}: {field.Name}", null,
                    "SHIP can only let people edit their recovery email (otherMailbox), mobile phone (mobile) and photo (jpegPhoto), because it checks what goes into each one.");
            }
        }

        context.Propose(new PwmProposal(section, nameof(ProfilePolicy.EditableAttributes), new JsonArray([.. editable.Select(name => JsonValue.Create(name))]), ["updateAttributes.form"])
        {
            Note = limitedNote,
            Recommended = !limited,
        });
        context.Propose(new PwmProposal(section, nameof(ProfilePolicy.PhotoEnabled), photo, ["updateAttributes.form"]) { Note = limitedNote, Recommended = !limited });

        // Like PWM, SHIP can email a code to a new recovery email before saving it. Only ever turned on from here.
        if (context.Flag("updateAttributes.email.verification", ProfileArea, pwmDefault: false).Value != false)
        {
            context.Propose(new PwmProposal(section, nameof(ProfilePolicy.VerifyRecoveryEmail), nameof(VerificationMode.Required), ["updateAttributes.email.verification"])
            {
                Note = editable.Contains(ProfileAttributes.RecoveryEmail, StringComparer.Ordinal)
                    ? "SHIP emails the code to the new address, and needs mail set up (under Mail) to send it."
                    : "Applies once people may edit their recovery email. SHIP emails the code to the new address, and needs mail set up (under Mail) to send it.",
            });
        }

        if (context.Text("updateAttributes.sms.verification", ProfileArea) is { } texted && string.Equals(texted.Trim(), "true", StringComparison.OrdinalIgnoreCase))
        {
            context.Note(ProfileArea, "updateAttributes.sms.verification", texted, "SHIP doesn't send a code to check a new phone number yet.");
        }
    }

    private static List<FormField> FormFields(Context context, PwmSetting form, string area)
    {
        var fields = new List<FormField>();
        foreach (var (node, _) in context.Json(form, area))
        {
            if (PwmJson.Text(node, "name")?.Trim() is { Length: > 0 and <= 64 } name && AttributeName().IsMatch(name))
            {
                fields.Add(new FormField(name, PwmJson.Text(node, "type") ?? "text", PwmJson.Flag(node, "readonly") ?? false));
            }
            else
            {
                context.Note(area, form.Name, PwmJson.Text(node, "name"), "A form field without a usable attribute name was skipped.");
            }
        }

        return fields;
    }

    private sealed record FormField(string Name, string Type, bool ReadOnly);
}
