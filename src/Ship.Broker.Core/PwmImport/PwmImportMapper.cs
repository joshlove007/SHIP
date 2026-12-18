using System.Globalization;
using System.Text.Json.Nodes;
using Ship.Channel;

namespace Ship.Broker.Core.PwmImport;

/// <summary>
/// Maps a PWM 2.0 configuration to SHIP settings. Every value is checked the way Settings would check it, and anything that
/// can't be used as it is (or would make SHIP less careful than PWM was) is left out or not picked, with the reason. Settings
/// missing from the file mean PWM used its default, so the few defaults that matter are known here.
/// </summary>
public static partial class PwmImportMapper
{
    private const string QuestionsArea = "Security questions";
    private const string RecoveryArea = "Forgotten passwords";
    private const string RegistrationArea = "Self-registration";
    private const string ProfileArea = "Profile editing";
    private const string MailArea = "Mail";
    private const string GeneralArea = "General";
    private const string PasswordsArea = "Passwords";
    private const string SignInArea = "Sign-in";
    private const int MaxShownValueLength = 200;

    public static PwmImportPlan Map(PwmConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var context = new Context(configuration);
        MapQuestions(context);
        MapRecovery(context);
        MapAuthenticator(context);
        MapRegistration(context);
        MapProfile(context);
        MapMail(context);
        MapBranding(context);
        MapPasswordRules(context);
        MapSignIn(context);
        return context.Finish();
    }

    /// <summary>A value in a few words for the preview and the CLI: on/off, lists joined, text as it is.</summary>
    public static string Describe(JsonNode? value) => value switch
    {
        null => "None",
        JsonArray { Count: 0 } => "None",
        JsonArray items => string.Join(", ", items.Select(Describe)),
        JsonValue flag when flag.TryGetValue<bool>(out var on) => on ? "On" : "Off",
        JsonValue text when text.TryGetValue<string>(out var words) => words.Length == 0 ? "None" : words,
        _ => value.ToJsonString(),
    };

    /// <summary>Text from the file, shortened and on one line, so it can be shown safely.</summary>
    internal static string Shown(string text)
    {
        var line = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        line = new string([.. line.Where(c => !char.IsControl(c))]);
        return line.Length > MaxShownValueLength ? line[..MaxShownValueLength] + "…" : line;
    }

    private sealed class Context(PwmConfiguration configuration)
    {
        private readonly List<PwmProposal> _proposals = [];
        private readonly List<PwmImportNote> _notes = [];
        private readonly HashSet<string> _handled = new(StringComparer.Ordinal);
        private readonly HashSet<string> _handledBundles = new(StringComparer.Ordinal);
        private readonly HashSet<string> _notedProfiles = new(StringComparer.Ordinal);
        private readonly ILookup<string, PwmSetting> _settings = configuration.Settings.ToLookup(setting => setting.Key, StringComparer.Ordinal);

        /// <summary>
        /// Why SHIP might ask fewer security questions (or need fewer right) than PWM did, when the counts weren't imported
        /// as they were; recovery isn't picked to turn on then.
        /// </summary>
        public string? QuestionCountsProblem { get; set; }

        /// <summary>
        /// The setting for a key: the one without a profile, or else the one from the first profile in its family's list
        /// (<c>recovery.profile.list</c> and so on; PWM tries profiles in order, so the first is the one most people got).
        /// A key the first profile doesn't have is at PWM's default there, so this returns null for it, whatever other
        /// profiles say. Other profiles are reported once per family.
        /// </summary>
        public PwmSetting? Find(string key, string area)
        {
            _handled.Add(key);
            var all = _settings[key].ToList();
            if (all.Count == 0)
            {
                return null;
            }

            if (all.FirstOrDefault(setting => setting.Profile is null) is { } plain)
            {
                return plain;
            }

            var family = ProfileFamily(key);
            _handled.Add(family);
            var listed = _settings[family].FirstOrDefault(setting => setting.Profile is null)?.Values
                .Select(value => value.Text.Trim()).Where(profile => profile.Length > 0).Distinct(StringComparer.Ordinal).ToList() ?? [];
            // A family without a list in the file has PWM's default list, which is just "default".
            var first = listed.Count > 0 ? listed[0] : "default";
            var others = listed.Concat(all.Select(setting => setting.Profile!)).Where(profile => profile != first).Distinct(StringComparer.Ordinal).ToList();
            if (others.Count > 0 && _notedProfiles.Add(family))
            {
                Note(area, family, string.Join(", ", others.Prepend(first).Select(Shown)),
                    $"PWM had {others.Count + 1} profiles here. SHIP imported the first one (\"{Shown(first)}\") only; set up the others by hand (for forgotten passwords, as recovery profiles).");
            }

            return all.FirstOrDefault(setting => setting.Profile == first);
        }

        public string? Text(string key, string area) => Find(key, area) is { } setting ? FirstText(setting) : null;

        /// <summary>A switch: its value, or PWM's default when the file doesn't have it. Null when the value isn't on or off.</summary>
        public (bool? Value, bool IsDefault) Flag(string key, string area, bool pwmDefault)
        {
            if (Find(key, area) is not { } setting)
            {
                return (pwmDefault, true);
            }

            if (bool.TryParse(FirstText(setting)?.Trim(), out var value))
            {
                return (value, false);
            }

            NotUsable(area, setting, "PWM's value isn't on or off.");
            return (null, false);
        }

        /// <summary>A whole number: its value, or PWM's default when the file doesn't have it. Null when it isn't one.</summary>
        public (long? Value, bool IsDefault) Number(string key, string area, long? pwmDefault)
        {
            if (Find(key, area) is not { } setting)
            {
                return (pwmDefault, true);
            }

            if (long.TryParse(FirstText(setting)?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value))
            {
                return (value, false);
            }

            NotUsable(area, setting, "PWM's value isn't a whole number.");
            return (null, false);
        }

        /// <summary>Each value read as PWM's JSON; values that can't be read are reported and skipped.</summary>
        public List<(JsonNode Node, string Locale)> Json(PwmSetting setting, string area)
        {
            var result = new List<(JsonNode, string)>();
            var broken = 0;
            foreach (var value in setting.Values)
            {
                if (PwmJson.TryParse(value.Text, out var node))
                {
                    result.Add((node, value.Locale));
                }
                else
                {
                    broken++;
                }
            }

            if (broken > 0)
            {
                Note(area, setting.Name, null, broken == 1 ? "One value couldn't be read, so it was skipped." : $"{broken} values couldn't be read, so they were skipped.");
            }

            return result;
        }

        public string? Bundle(string bundle, string key)
        {
            _handledBundles.Add(bundle + ":" + key);
            var entry = configuration.Bundles.FirstOrDefault(candidate => candidate.Bundle == bundle && candidate.Key == key);
            return entry is null ? null : FirstText(entry.Values);
        }

        public bool Has(string key) => _settings[key].Any();

        public IEnumerable<PwmSetting> Starting(string prefix) =>
            configuration.Settings.Where(setting => setting.Key.StartsWith(prefix, StringComparison.Ordinal));

        public void Handle(string key) => _handled.Add(key);

        public void Propose(PwmProposal proposal)
        {
            if (!_proposals.Any(existing => existing.Section == proposal.Section && existing.Setting == proposal.Setting))
            {
                _proposals.Add(proposal);
            }
        }

        public void Propose(string section, string setting, JsonNode? value, params string[] from) => Propose(new PwmProposal(section, setting, value, from));

        public void Note(string area, string setting, string? value, string reason, PwmImportNoteKind kind = PwmImportNoteKind.NotImported) =>
            _notes.Add(new PwmImportNote(area, setting, value is null ? null : Shown(value), reason, kind));

        public void NotUsable(string area, PwmSetting setting, string reason) => Note(area, setting.Name, FirstText(setting), reason);

        public PwmImportPlan Finish()
        {
            var unused = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var setting in configuration.Settings)
            {
                if (setting.IsSecret)
                {
                    if (_handled.Add(setting.Key))
                    {
                        Note(Area(setting.Key), setting.Key, null, setting.Key == "email.smtp.userpassword"
                            ? "SHIP never imports PWM's passwords. Enter the SMTP password again when you import the mail settings, or later under Mail."
                            : "SHIP never imports PWM's passwords and keys, and doesn't need this one.", PwmImportNoteKind.Secret);
                    }
                }
                else if (!_handled.Contains(setting.Key) && !(setting.Syntax == "PROFILE" && setting.Key.EndsWith(".profile.list", StringComparison.Ordinal)))
                {
                    unused.Add(setting.Key);
                }
            }

            foreach (var bundle in configuration.Bundles.Where(bundle => !_handledBundles.Contains(bundle.Bundle + ":" + bundle.Key)))
            {
                unused.Add($"{bundle.Bundle[(bundle.Bundle.LastIndexOf('.') + 1)..]} text: {bundle.Key}");
            }

            return new PwmImportPlan(configuration.Version, [.. _proposals], [.. _notes], [.. unused]);
        }

        private static string? FirstText(PwmSetting setting) => FirstText(setting.Values);

        private static string? FirstText(IReadOnlyList<PwmValue> values) =>
            values.FirstOrDefault(value => value.Locale.Length == 0)?.Text ?? (values.Count > 0 ? values[0].Text : null);

        private static string Area(string key) => key switch
        {
            _ when key.StartsWith("email.", StringComparison.Ordinal) => MailArea,
            _ when key.StartsWith("ldap.", StringComparison.Ordinal) => "Directory",
            _ when key.StartsWith("recovery.", StringComparison.Ordinal) => RecoveryArea,
            _ => "Other",
        };

        // Which profile list a profile setting belongs to. Most follow their key's first part; a few recovery settings are
        // named after challenges.
        private static string ProfileFamily(string key) => key switch
        {
            "challenge.token.sendMethod" or "challenge.allowUnlock" or "challenge.requiredAttributes" or "challenge.enforceMinimumPasswordLifetime" => "recovery.profile.list",
            _ => key.IndexOf('.', StringComparison.Ordinal) is > 0 and var dot ? key[..dot] + ".profile.list" : key + ".profile.list",
        };
    }
}
