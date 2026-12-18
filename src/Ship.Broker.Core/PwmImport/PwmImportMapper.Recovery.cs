using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.PwmImport;

public static partial class PwmImportMapper
{
    private const int MaxQuestions = 100;
    private static readonly string[] QuestionKeys = ["challenge.requiredChallenges", "challenge.randomChallenges"];

    private static void MapQuestions(Context context)
    {
        const string section = SecurityQuestionsPolicy.SectionName;
        var (enabled, enabledIsDefault) = context.Flag("challenge.enable", QuestionsArea, pwmDefault: true);
        if (enabled is { } on)
        {
            context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.Enabled), on, ["challenge.enable"]) { Note = enabledIsDefault ? "PWM's default." : null });
        }

        var required = Challenges(context, "challenge.requiredChallenges");
        var random = Challenges(context, "challenge.randomChallenges");
        if (required is null && random is null)
        {
            context.Note(QuestionsArea, "challenge.randomChallenges", null,
                "PWM's own sample questions were in use. SHIP keeps its own list; check it under Security questions.");
            MapQuestionCounts(context, 0, null, incomplete: false, []);
        }
        else
        {
            // Without the random list PWM used its own sample questions; skipped questions were asked by PWM too. Either way the
            // counts below could come out lower than what PWM asked for.
            var incomplete = random is null || required?.Skipped > 0 || random?.Skipped > 0;
            MapQuestionList(context, required?.Items ?? [], random?.Items, incomplete);
        }

        var (caseInsensitive, _) = context.Flag("challenge.caseInsensitive", QuestionsArea, pwmDefault: true);
        if (caseInsensitive is { } ignoreCase)
        {
            context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.CaseInsensitive), ignoreCase, ["challenge.caseInsensitive"])
            {
                Note = "Applies to answers saved from now on. Answers people set up in PWM are still checked the way PWM saved them.",
            });
        }

        var (forceSetup, _) = context.Flag("challenge.forceSetup", QuestionsArea, pwmDefault: true);
        if (forceSetup is { } force)
        {
            context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.PromptAfterSignIn), force, ["challenge.forceSetup"])
            {
                Note = force ? "PWM made people set up their answers before going on. SHIP reminds them after they sign in, but they can skip it." : null,
            });
        }

        MapAnswerStorage(context);
    }

    private static void MapQuestionList(Context context, List<Challenge> required, List<Challenge>? random, bool incomplete)
    {
        const string section = SecurityQuestionsPolicy.SectionName;
        string[] from = [.. QuestionKeys.Where(context.Has)];
        var all = required.Concat(random ?? []).ToList();
        var pool = all.Where(item => item.AdminDefined && item.Text is not null).Select(item => item.Text!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (pool.Count > MaxQuestions)
        {
            context.Note(QuestionsArea, from[^1], $"{pool.Count} questions", $"SHIP keeps up to {MaxQuestions} questions, so only the first {MaxQuestions} were taken.");
            pool = pool[..MaxQuestions];
        }

        if (pool.Count > 0)
        {
            context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.Questions), new JsonArray([.. pool.Select(text => JsonValue.Create(text))]), from)
            {
                Note = required.Count > 0
                    ? $"PWM made everyone answer {required.Count} particular question{(required.Count == 1 ? string.Empty : "s")}; SHIP lets people choose from the whole list."
                    : null,
            });
        }

        context.Propose(section, nameof(SecurityQuestionsPolicy.AllowCustomQuestions), all.Any(item => !item.AdminDefined), from);

        MapQuestionCounts(context, required.Count, random?.Count, incomplete, from);

        var minimums = all.Where(item => item.MinLength > 0).Select(item => item.MinLength).DefaultIfEmpty(0).Max();
        var maximums = all.Where(item => item.MaxLength > 0).Select(item => item.MaxLength).DefaultIfEmpty(0).Max();
        if (minimums is >= 1 and <= 100)
        {
            context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.MinimumAnswerLength), minimums, from)
            {
                Note = "PWM sets this per question; SHIP uses the longest of them for every question.",
            });
        }

        if (maximums is >= 1 and <= 500 && maximums >= minimums)
        {
            context.Propose(section, nameof(SecurityQuestionsPolicy.MaximumAnswerLength), maximums, from);
        }
    }

    /// <summary>
    /// How many questions people answer and recovery asks: PWM asks every required question plus a number of the random ones,
    /// and all of them must be right. <paramref name="random"/> is null when PWM used its own sample questions.
    /// </summary>
    private static void MapQuestionCounts(Context context, int required, int? random, bool incomplete, string[] from)
    {
        const string section = SecurityQuestionsPolicy.SectionName;
        var (setupRandoms, setupIsDefault) = context.Number("challenge.minRandomsSetup", QuestionsArea, pwmDefault: 4);
        var (askRandoms, askIsDefault) = context.Number("challenge.minRandomRequired", QuestionsArea, pwmDefault: 2);
        if (setupRandoms is not { } setup || askRandoms is not { } ask)
        {
            context.QuestionCountsProblem = "How many questions PWM asked couldn't be read.";
            return;
        }

        if (random is { } count)
        {
            setup = setup <= 0 ? count : Math.Min(setup, count);
        }
        else if (setup <= 0)
        {
            context.QuestionCountsProblem = "PWM asked for all of its own sample questions, so how many it asked isn't imported.";
            return;
        }

        var toSet = required + (int)Math.Min(setup, 100);
        var toAsk = required + (int)Math.Clamp(ask, 0, setup);
        if (toSet is < 1 or > 10 || toAsk is < 1 or > 10)
        {
            context.Note(QuestionsArea, "challenge.minRandomsSetup", $"{toSet} answers, {toAsk} asked",
                "SHIP asks people to answer 1 to 10 questions, and asks 1 to 10 of them. Choose how many under Security questions.");
            context.QuestionCountsProblem = "PWM asked for more answers than SHIP can, so how many it asked isn't imported.";
            return;
        }

        var countsNote = incomplete
            ? "Some of the questions PWM used aren't imported (or it used its own sample questions), so this may be lower than what PWM asked for. Check it."
            : random is null && required == 0 && setupIsDefault && askIsDefault ? "PWM's defaults." : null;
        context.QuestionCountsProblem = incomplete ? countsNote : null;
        context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.QuestionsToSet), toSet, [.. from, "challenge.minRandomsSetup"])
        {
            Note = countsNote,
            Recommended = !incomplete,
        });
        context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.QuestionsToAsk), toAsk, [.. from, "challenge.minRandomRequired"])
        {
            Note = countsNote,
            Recommended = !incomplete,
        });
        context.Propose(new PwmProposal(Recovery.RecoveryPolicy.SectionName, nameof(Recovery.RecoveryPolicy.CorrectAnswersRequired), toAsk, ["challenge.minRandomRequired"])
        {
            Note = incomplete ? countsNote : "PWM needed every question it asked answered correctly.",
            Recommended = !incomplete,
        });
    }

    /// <summary>Where PWM kept answers. SHIP reads them only from the directory attribute.</summary>
    private static void MapAnswerStorage(Context context)
    {
        const string section = SecurityQuestionsPolicy.SectionName;
        var read = context.Text("recovery.response.readPreference", QuestionsArea)?.Trim() ?? "LDAP";
        context.Handle("recovery.response.writePreference");
        var places = read.Split('-', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (!places.Contains("LDAP", StringComparer.Ordinal))
        {
            context.Note(QuestionsArea, "recovery.response.readPreference", read,
                "PWM kept answers in its own database, which SHIP can't read. People set up their questions again in SHIP.");
            return;
        }

        if (places.Length > 1)
        {
            context.Note(QuestionsArea, "recovery.response.readPreference", read,
                "SHIP only reads the answers PWM kept in Active Directory. People whose answers were only in PWM's database set them up again.");
        }

        var attribute = context.Text("challenge.userAttribute", QuestionsArea)?.Trim() ?? SecurityQuestionsPolicy.DefaultAttribute;
        if (!AttributeName().IsMatch(attribute))
        {
            context.Note(QuestionsArea, "challenge.userAttribute", attribute, "This isn't an attribute name SHIP can use.");
            return;
        }

        context.Propose(new PwmProposal(section, nameof(SecurityQuestionsPolicy.Storage), nameof(ResponseStorage.DirectoryAttribute), ["recovery.response.readPreference"])
        {
            Note = "So the answers people set up in PWM keep working.",
        });
        context.Propose(section, nameof(SecurityQuestionsPolicy.Attribute), attribute, "challenge.userAttribute");
    }

    /// <summary>PWM's questions for the default language, or null when the file doesn't have the setting.</summary>
    private static (List<Challenge> Items, int Skipped)? Challenges(Context context, string key)
    {
        if (context.Find(key, QuestionsArea) is not { } setting)
        {
            return null;
        }

        var values = context.Json(setting, QuestionsArea);
        var locale = values.Any(value => value.Locale.Length == 0) ? string.Empty : values.FirstOrDefault().Locale ?? string.Empty;
        var others = values.Select(value => value.Locale).Where(other => other != locale).Distinct(StringComparer.Ordinal).ToList();
        if (others.Count > 0)
        {
            context.Note(QuestionsArea, setting.Name, string.Join(", ", others),
                "Questions in other languages aren't imported: SHIP shows questions as they're written.");
        }

        var result = new List<Challenge>();
        foreach (var (node, _) in values.Where(value => value.Locale == locale))
        {
            var adminDefined = PwmJson.Flag(node, "adminDefined") ?? true;
            var text = PwmJson.Text(node, "text") is { } raw ? string.Join(' ', raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)) : null;
            if (adminDefined && (string.IsNullOrEmpty(text) || text.Length > SecurityQuestionsPolicy.MaxQuestionLength || text.Any(char.IsControl)))
            {
                context.Note(QuestionsArea, setting.Name, text, string.IsNullOrEmpty(text)
                    ? "A question without text was skipped."
                    : $"SHIP's questions can be at most {SecurityQuestionsPolicy.MaxQuestionLength} characters, on one line, so this one was skipped.");
                continue;
            }

            result.Add(new Challenge(
                adminDefined ? text : null,
                adminDefined,
                (int)Math.Clamp(PwmJson.Number(node, "minLength") ?? 0, 0, 10_000),
                (int)Math.Clamp(PwmJson.Number(node, "maxLength") ?? 0, 0, 10_000)));
        }

        // Values that couldn't be read count too, whatever their language: they may have been in this one.
        var skipped = setting.Values.Count - values.Count + values.Count(value => value.Locale == locale) - result.Count;
        return (result, skipped);
    }

    private static void MapRecovery(Context context)
    {
        const string section = Recovery.RecoveryPolicy.SectionName;
        var (enabled, enabledIsDefault) = context.Flag("recovery.enable", RecoveryArea, pwmDefault: true);
        var (ous, problem) = WhoMayRecover(context);
        var (methods, methodsProblem) = MapRecoveryMethods(context);
        if (enabled is false)
        {
            context.Propose(section, nameof(Recovery.RecoveryPolicy.Enabled), false, "recovery.enable");
        }
        else if (enabled is true && ous is not null)
        {
            // Turning recovery on with methods that ask for less than PWM did (or SHIP's own, when PWM's can't be used) is the
            // admin's call, never picked for them.
            // The same for security questions when SHIP would ask fewer of them than PWM did.
            var usesQuestions = methods.Any(proposal => proposal.Setting == nameof(Recovery.RecoveryPolicy.SecurityQuestions) &&
                                                        Describe(proposal.Value) != nameof(Recovery.RecoveryMethodUse.Off));
            var holdBack = methodsProblem ??
                           (usesQuestions && context.QuestionCountsProblem is { } counts
                               ? counts + " Check how many questions recovery asks under Security questions before turning it on."
                               : null);
            context.Propose(new PwmProposal(section, nameof(Recovery.RecoveryPolicy.Enabled), true, ["recovery.enable"])
            {
                Note = holdBack ?? (enabledIsDefault ? "PWM's default." : null),
                Recommended = holdBack is null,
            });
        }
        else if (enabled is true)
        {
            context.Note(RecoveryArea, "recovery.enable", "On", "Not turned on here, because SHIP can't limit it to the same people. " + problem);
        }

        if (ous is not null)
        {
            context.Propose(new PwmProposal(section, nameof(Recovery.RecoveryPolicy.AllowedOus), ous, context.Has("recovery.queryMatch") ? ["recovery.queryMatch"] : ["recovery.enable"])
            {
                Note = ous.Count == 0 ? "Everyone in the domain, like PWM. Not picked while SHIP is limited to some OUs, since it would let more people in." : null,
                OnlyWhenUnset = ous.Count == 0,
            });
        }

        foreach (var proposal in methods)
        {
            context.Propose(proposal);
        }

        var (unlock, _) = context.Flag("challenge.allowUnlock", RecoveryArea, pwmDefault: true);
        if (unlock is { } clears)
        {
            context.Propose(section, nameof(Recovery.RecoveryPolicy.UnlockOnReset), clears, "challenge.allowUnlock");
        }

        if (context.Text("recovery.action", RecoveryArea)?.Trim() is { } action)
        {
            if (action == "RESETPW")
            {
                context.Note(RecoveryArea, "recovery.action", action, "SHIP lets people choose a new password too.", PwmImportNoteKind.AlreadyMatches);
            }
            else
            {
                context.Note(RecoveryArea, "recovery.action", action, "SHIP never sends passwords by email; people always choose a new one themselves.");
            }
        }

        foreach (var key in new[] { "token.length", "token.lifetime", "token.characters" })
        {
            if (context.Text(key, RecoveryArea) is { } value)
            {
                context.Note(RecoveryArea, key, value, "SHIP's codes are always 8 digits and expire after 15 minutes.");
            }
        }

        if (context.Text("recovery.bogus.user.enable", RecoveryArea) is { } bogus)
        {
            context.Note(RecoveryArea, "recovery.bogus.user.enable", bogus, "SHIP always answers the same way whether or not an account exists.", PwmImportNoteKind.AlreadyMatches);
        }

        foreach (var key in new[] { "recovery.form", "challenge.requiredAttributes" })
        {
            if (context.Find(key, RecoveryArea) is { } form)
            {
                context.Note(RecoveryArea, form.Name, null, "SHIP only asks for the username; it can't ask for other details first.");
            }
        }

        if (context.Text("recovery.token.resend.enable", RecoveryArea) is { } resend)
        {
            context.Note(RecoveryArea, "recovery.token.resend.enable", resend, "In SHIP people can always ask for a new code, at most once a minute.", PwmImportNoteKind.AlreadyMatches);
        }

        if (context.Text("recovery.allowWhenLocked", RecoveryArea) is { } locked)
        {
            context.Note(RecoveryArea, "recovery.allowWhenLocked", locked, "SHIP always lets locked-out users reset their password; Unlock the account on reset decides whether the lockout is cleared.",
                string.Equals(locked.Trim(), "true", StringComparison.OrdinalIgnoreCase) ? PwmImportNoteKind.AlreadyMatches : PwmImportNoteKind.NotImported);
        }
    }

    /// <summary>
    /// Who PWM let recover, as SHIP's AllowedOus: every user (an empty list), or the bases of match-all LDAP queries. Groups,
    /// single users and real filters can't be expressed there, so they're refused with the reason.
    /// </summary>
    private static (JsonArray? Ous, string? Problem) WhoMayRecover(Context context)
    {
        if (context.Find("recovery.queryMatch", RecoveryArea) is not { } setting)
        {
            return ([], null);
        }

        var permissions = context.Json(setting, RecoveryArea);
        if (permissions.Count == 0)
        {
            return (null, "PWM's list of who may use it couldn't be read.");
        }

        // PWM lets in anyone any entry matches, so one entry for everyone means everyone.
        if (permissions.Any(permission => PwmJson.Text(permission.Node, "type") == "ldapAllUsers" ||
                                          ((PwmJson.Text(permission.Node, "type") ?? "ldapQuery") == "ldapQuery" &&
                                           MatchesEveryone(PwmJson.Text(permission.Node, "ldapQuery")) &&
                                           string.IsNullOrWhiteSpace(PwmJson.Text(permission.Node, "ldapBase")))))
        {
            return ([], null);
        }

        var bases = new List<string>();
        foreach (var (permission, _) in permissions)
        {
            var type = PwmJson.Text(permission, "type") ?? "ldapQuery";
            var ldapBase = PwmJson.Text(permission, "ldapBase")?.Trim();
            var query = PwmJson.Text(permission, "ldapQuery")?.Trim();
            if (type == "ldapQuery" && MatchesEveryone(query) && ldapBase is not null && SimpleDistinguishedName().IsMatch(ldapBase))
            {
                bases.Add(ldapBase);
                continue;
            }

            var who = type switch
            {
                "ldapGroup" => $"members of the group {Shown(ldapBase ?? string.Empty)}",
                "ldapUser" => $"the account {Shown(ldapBase ?? string.Empty)}",
                _ => $"accounts matching the LDAP filter {Shown(query ?? string.Empty)}",
            };
            return (null, $"PWM only let {who} use it. SHIP chooses by OU here, or by group in a recovery profile; set that up under Forgotten passwords.");
        }

        return (new JsonArray([.. bases.Distinct(StringComparer.OrdinalIgnoreCase).Select(ou => JsonValue.Create(ou))]), null);
    }

    private static bool MatchesEveryone(string? query) =>
        string.IsNullOrWhiteSpace(query) || string.Equals(query.Replace(" ", string.Empty, StringComparison.Ordinal), "(objectClass=*)", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// PWM's ways to prove who you are, as SHIP's email code, security questions and authenticator app. The problem says why turning recovery on
    /// with them would ask for less than PWM did (or that they couldn't be used at all).
    /// </summary>
    private static (List<PwmProposal> Proposals, string? Problem) MapRecoveryMethods(Context context)
    {
        const string unreadable = "PWM's recovery methods couldn't be read, so they weren't imported.";
        const string section = Recovery.RecoveryPolicy.SectionName;
        var states = new Dictionary<string, string>(StringComparer.Ordinal) { ["CHALLENGE_RESPONSES"] = "required" };
        long minimumOptional = 0;
        if (context.Find("recovery.verificationMethods", RecoveryArea) is { } setting)
        {
            if (context.Json(setting, RecoveryArea).FirstOrDefault().Node is not JsonObject methods || methods["methodSettings"] is not JsonObject byMethod)
            {
                context.NotUsable(RecoveryArea, setting, unreadable);
                return ([], unreadable + " Check the methods under Forgotten passwords before turning it on.");
            }

            states.Clear();
            foreach (var (method, value) in byMethod)
            {
                var state = PwmJson.Text(value, "enabledState") ?? "disabled";
                if (state is not ("disabled" or "required" or "optional"))
                {
                    context.NotUsable(RecoveryArea, setting, unreadable);
                    return ([], unreadable + " Check the methods under Forgotten passwords before turning it on.");
                }

                states[method] = state;
            }

            minimumOptional = PwmJson.Number(methods, "minOptionalRequired") ?? 0;
        }

        string State(string method) => states.TryGetValue(method, out var state) ? state : "disabled";

        var dropped = new List<(string Label, string State)>();
        var token = State("TOKEN");
        var sendBy = context.Text("challenge.token.sendMethod", RecoveryArea)?.Trim() ?? "EMAILONLY";
        if (token != "disabled" && sendBy is not ("EMAILONLY" or "CHOICE_SMS_EMAIL"))
        {
            dropped.Add(("codes by text message", token));
            context.Note(RecoveryArea, "challenge.token.sendMethod", sendBy, "SHIP doesn't send codes by text message yet, only by email.");
            token = "disabled";
        }
        else if (token != "disabled" && sendBy == "CHOICE_SMS_EMAIL")
        {
            context.Note(RecoveryArea, "challenge.token.sendMethod", sendBy, "SHIP sends codes by email only.");
        }

        foreach (var (method, label) in new[]
                 {
                     ("PREVIOUS_AUTH", "a previous sign-in"), ("ATTRIBUTES", "answers from directory attributes"),
                     ("REMOTE_RESPONSES", "external responses"), ("OAUTH", "OAuth"),
                 })
        {
            if (State(method) != "disabled")
            {
                dropped.Add((label, State(method)));
                context.Note(RecoveryArea, "recovery.verificationMethods", $"{method}: {State(method)}", $"SHIP can't check {label} yet.");
            }
        }

        var questions = State("CHALLENGE_RESPONSES");
        var otp = State("OTP");
        var shipOptional = new[] { token, questions, otp }.Count(state => state == "optional");
        if (token == "disabled" && questions == "disabled" && otp == "disabled")
        {
            const string none = "SHIP can't check any of the ways PWM used to prove who someone is, so the recovery methods weren't imported.";
            context.Note(RecoveryArea, "recovery.verificationMethods", null, none);
            return ([], none + " Choose methods under Forgotten passwords before turning it on.");
        }

        // Fewer checks than PWM made is never picked for the admin: a required method SHIP can't check, or optional ones it
        // needed more of than SHIP can offer.
        var weaker = dropped.Any(method => method.State == "required") || (minimumOptional > shipOptional && dropped.Any(method => method.State == "optional"));
        var note = weaker
            ? $"PWM also asked for {string.Join(" and ", dropped.Select(method => method.Label).Distinct(StringComparer.Ordinal))}, which SHIP can't check, so SHIP would ask for less. Choose this only if that's what you want."
            : null;
        string[] from = context.Has("recovery.verificationMethods") ? ["recovery.verificationMethods"] : [];
        List<PwmProposal> proposals =
        [
            new(section, nameof(Recovery.RecoveryPolicy.EmailCode), Use(token), [.. from, "challenge.token.sendMethod"]) { Note = note, Recommended = !weaker },
            new(section, nameof(Recovery.RecoveryPolicy.SecurityQuestions), Use(questions), from) { Note = note, Recommended = !weaker },
            new(section, nameof(Recovery.RecoveryPolicy.Authenticator), Use(otp), from)
            {
                Note = otp == "disabled" ? note : string.Join(' ', new[] { note, AuthenticatorRecoveryNote }.OfType<string>()),
                Recommended = !weaker,
            },
            new(section, nameof(Recovery.RecoveryPolicy.MinimumOptionalMethods), (int)Math.Clamp(minimumOptional, 0, shipOptional), from) { Note = note, Recommended = !weaker },
        ];
        return (proposals, note);
    }

    private static string Use(string state) => state switch
    {
        "required" => nameof(Recovery.RecoveryMethodUse.Required),
        "optional" => nameof(Recovery.RecoveryMethodUse.Optional),
        _ => nameof(Recovery.RecoveryMethodUse.Off),
    };

    private sealed record Challenge(string? Text, bool AdminDefined, int MinLength, int MaxLength);

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();

    // OU=..., CN=... and DC=... parts with no escaped characters, ending in the domain: enough for the bases PWM is given.
    [GeneratedRegex(@"^(?:(?:OU|CN)=[^,=\\+<>#;""\x00-\x1f]+,)*(?:DC=[A-Za-z0-9-]+)(?:,DC=[A-Za-z0-9-]+)*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SimpleDistinguishedName();
}
