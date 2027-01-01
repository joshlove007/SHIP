using System.Reflection;
using System.Text.RegularExpressions;
using Ship.Portal.Embedding;

namespace Ship.Tests;

/// <summary>
/// Dock 1.6 A26: every control that can make a framed sensitive submit is guarded. The test reads the portal's source: a
/// method is sensitive when it sends a sensitive broker operation (<see cref="FramedOperations"/>) or authorizes a change
/// the portal makes itself (AdminClient.AuthorizeChangeAsync), or calls a method that does; a control whose click or form
/// submit reaches one must carry <c>data-guard</c>.
/// </summary>
public partial class GuardedControlsTests
{
    private static string Root()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root!.FullName, "Ship.slnx")))
        {
            root = root.Parent;
        }

        return Path.Combine(root.FullName, "src", "Ship.Portal");
    }

    private static IEnumerable<string> Sources(string root, string pattern) =>
        Directory.EnumerateFiles(root, pattern, SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal) &&
                           !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));

    // "AdminOperations.ResetPassword" for each sensitive operation constant.
    private static HashSet<string> SensitiveConstants() =>
    [
        .. typeof(Ship.Channel.BrokerOperations).Assembly.GetTypes()
            .Where(type => type.IsAbstract && type.IsSealed && type.Name.EndsWith("Operations", StringComparison.Ordinal))
            .SelectMany(type => type.GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(field => field.IsLiteral && field.FieldType == typeof(string))
                .Where(field => FramedOperations.IsSensitive((string)field.GetRawConstantValue()!))
                .Select(field => $"{type.Name}.{field.Name}")),
    ];

    // Each method of a file with its body: its parameters and its block or expression, matched by brackets.
    private static IEnumerable<(string Name, string Body)> Methods(string text)
    {
        foreach (Match match in Declaration().Matches(text))
        {
            var open = match.Index + match.Length - 1;
            var close = Matching(text, open, '(', ')');
            var next = close + 1;
            while (next < text.Length && char.IsWhiteSpace(text[next]))
            {
                next++;
            }

            int end;
            if (next < text.Length && text[next] == '{')
            {
                end = Matching(text, next, '{', '}');
            }
            else if (next + 1 < text.Length && text[next] == '=' && text[next + 1] == '>')
            {
                end = text.IndexOf(';', next);
                for (var depth = 0; next < text.Length; next++)
                {
                    depth += text[next] is '(' or '{' or '[' ? 1 : text[next] is ')' or '}' or ']' ? -1 : 0;
                    if (depth == 0 && text[next] == ';')
                    {
                        end = next;
                        break;
                    }
                }
            }
            else
            {
                continue;
            }

            yield return (match.Groups["name"].Value, text[match.Index..Math.Max(end, open)]);
        }
    }

    private static int Matching(string text, int open, char opening, char closing)
    {
        var depth = 0;
        for (var index = open; index < text.Length; index++)
        {
            var c = text[index];
            if (c == '\'' && index + 2 < text.Length)
            {
                // A char literal: '"', '{', '\''.
                index += text[index + 1] == '\\' ? 3 : 2;
                continue;
            }

            if (c == '"')
            {
                // Skip a string (a verbatim or interpolated one may hold brackets).
                for (index++; index < text.Length && text[index] != '"'; index++)
                {
                    if (text[index] == '\\')
                    {
                        index++;
                    }
                }

                continue;
            }

            if (c == opening)
            {
                depth++;
            }
            else if (c == closing && --depth == 0)
            {
                return index;
            }
        }

        return text.Length - 1;
    }

    // The type a file holds: UserDetail for UserDetail.razor and UserDetail.razor.cs, AdminClient for AdminClient.cs,
    // FakeThing for FakeThing.Part.cs.
    private static string TypeOf(string file) => Path.GetFileName(file).Split('.')[0];

    // What each name in a file refers to: injected services, constructor parameters and fields, by their type's name.
    private static Dictionary<string, string> Receivers(string text)
    {
        var receivers = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match match in Receiver().Matches(text))
        {
            var type = match.Groups["type"].Value.Split('.')[^1];
            receivers.TryAdd(match.Groups["name"].Value, type);
        }

        return receivers;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> Bases = new(StringComparer.Ordinal);

    private static string ComponentBases(string root) => Bases.GetOrAdd(root, static root => string.Concat(Sources(Path.Combine(root, "Components"), "*.cs")
        .Where(file => !file.EndsWith(".razor.cs", StringComparison.Ordinal)).Select(File.ReadAllText)));

    private sealed record Method(string Type, string Name, string Body, Dictionary<string, string> Receivers, bool Component);

    private static bool IsComponent(string file) => file.EndsWith(".razor", StringComparison.Ordinal) || file.EndsWith(".razor.cs", StringComparison.Ordinal);

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string[]> Inherited = new(StringComparer.Ordinal);

    // The base components pages inherit (@inherits AdminPageBase, often through _Imports): a bare call in a component may be
    // one of theirs (RunUserCommandAsync, MoveObjectsAsync).
    private static string[] InheritedBases(string root) => Inherited.GetOrAdd(root, static root =>
    [
        .. Sources(root, "*.razor").SelectMany(file => Regex.Matches(File.ReadAllText(file), @"@inherits\s+(?:[\w.]+\.)?(\w+)").Select(match => match.Groups[1].Value))
            .Distinct(StringComparer.Ordinal),
    ]);

    private static List<Method> AllMethods(string root)
    {
        var files = Sources(root, "*.cs").Concat(Sources(root, "*.razor"))
            .Where(file => !file.EndsWith("FramedOperations.cs", StringComparison.Ordinal) && !file.EndsWith("BrokerClient.cs", StringComparison.Ordinal))
            .ToList();
        // A partial type's fields and injections are in any of its files (AdminPageBase.cs injects Admin for
        // AdminPageBase.Users.cs), and a component also has what its base components inject.
        var byType = files.GroupBy(TypeOf, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => string.Concat(group.Select(File.ReadAllText)), StringComparer.Ordinal);
        return
        [
            .. files.SelectMany(file =>
            {
                var component = IsComponent(file);
                var whole = byType[TypeOf(file)];
                var receivers = Receivers(component ? whole + ComponentBases(root) : whole);
                return Methods(File.ReadAllText(file)).Select(method => new Method(TypeOf(file), method.Name, method.Body, receivers, component));
            }),
        ];
    }

    /// <summary>
    /// The sensitive methods, as (type, name): ones that send a sensitive operation or authorize a portal-local change, and
    /// ones that call those, a bare call meaning the same type's method and <c>Admin.ResetPasswordAsync(</c> the method of
    /// whatever type <c>Admin</c> is injected or passed in as.
    /// </summary>
    internal static HashSet<(string Type, string Name)> SensitiveMethods(string root)
    {
        var constants = SensitiveConstants();
        var methods = AllMethods(root);
        var sensitive = new HashSet<(string, string)> { ("AdminClient", "AuthorizeChangeAsync") };
        var bases = InheritedBases(root);
        foreach (var method in methods)
        {
            if (Constant().Matches(method.Body).Any(match => constants.Contains(match.Value)))
            {
                sensitive.Add((method.Type, method.Name));
            }
        }

        for (var grown = true; grown;)
        {
            grown = false;
            foreach (var method in methods.Where(method => !sensitive.Contains((method.Type, method.Name))))
            {
                if (Reaches(method.Body, method.Type, method.Receivers, sensitive, method.Component ? bases : []))
                {
                    grown |= sensitive.Add((method.Type, method.Name));
                }
            }
        }

        return sensitive;
    }

    private static bool Reaches(string code, string owner, Dictionary<string, string> receivers, HashSet<(string, string)> sensitive, string[] bases) =>
        Calls().Matches(code).Any(call =>
        {
            var name = call.Groups["name"].Value;
            if (!call.Groups["receiver"].Success)
            {
                return sensitive.Contains((owner, name)) || bases.Any(inherited => sensitive.Contains((inherited, name)));
            }

            return receivers.TryGetValue(call.Groups["receiver"].Value, out var type) && sensitive.Contains((type, name));
        }) ||
        // A method passed on to be called later (StepUp.ConfirmPortalChangeAsync(..., AuthorizeUnpairAsync)).
        MethodArgument().Matches(code).Any(argument => sensitive.Contains((owner, argument.Groups["name"].Value)) ||
            bases.Any(inherited => sensitive.Contains((inherited, argument.Groups["name"].Value))));

    [GeneratedRegex(@"[(,]\s*(?<name>[A-Z]\w*Async)\s*(?=[,)])")]
    private static partial Regex MethodArgument();

    // Handlers the scan can't tell apart from a change, with why they aren't one.
    private static readonly HashSet<(string File, string Handler)> Exempt =
    [
        // Reloading Settings builds the action panels: it hands them RunBrokerActionAsync to call from their own guarded
        // buttons (SettingsPanelView), and calls nothing itself.
        ("SettingsPage.razor", "ReloadAsync"),
        ("SettingsPage.razor", "Discard"),
    ];

    [Fact]
    public void Every_control_that_can_make_a_sensitive_change_is_guarded()
    {
        var root = Root();
        var sensitive = SensitiveMethods(root);
        var offenders = new List<string>();
        // Base components (AdminPageBase, inherited through _Imports) inject clients too: their names count for every page.
        var bases = ComponentBases(root);
        foreach (var file in Sources(Path.Combine(root, "Components"), "*.razor"))
        {
            var text = File.ReadAllText(file);
            var code = File.Exists(file + ".cs") ? File.ReadAllText(file + ".cs") : string.Empty;
            var receivers = Receivers(text + code + bases);
            foreach (Match tag in Tag().Matches(text))
            {
                var handlers = Handler().Matches(tag.Value).Select(match => match.Groups["value"].Value).ToList();
                if (handlers.Count == 0 || !handlers.Any(handler => Reaches(MethodGroup().IsMatch(handler) ? handler + "(" : handler, TypeOf(file), receivers, sensitive, bases: InheritedBases(root))))
                {
                    continue;
                }

                // A form's submit: its submit button carries the guard, inside it or outside with form="its id".
                var formId = FormId().Match(tag.Value);
                var guarded = tag.Value.Contains("data-guard", StringComparison.Ordinal) ||
                              (FormTag().IsMatch(tag.Value) && (FormBody(text, tag.Index).Contains("data-guard", StringComparison.Ordinal) ||
                                  (formId.Success && Tag().Matches(text).Any(other => other.Value.Contains("data-guard", StringComparison.Ordinal) &&
                                      other.Value.Contains($"form=\"{formId.Groups["id"].Value}\"", StringComparison.Ordinal)))));
                if (!guarded && !Exempt.Contains((Path.GetFileName(file), handlers[0].Trim())))
                {
                    var line = text.AsSpan(0, tag.Index).Count('\n') + 1;
                    offenders.Add($"{Path.GetFileName(file)}:{line}: {Regex.Replace(tag.Value, @"\s+", " ")}");
                }
            }
        }

        Assert.True(offenders.Count == 0, $"Unguarded controls that make a sensitive change:\n{string.Join('\n', offenders)}");
    }

    // The framed user and group cards hide SHIP's own name heading (the host's card title shows it), so the guard's region is
    // the whole card: a sensitive button there is only in view along with the visible line saying who or what it acts on.
    [Theory]
    [InlineData("AdminUserSurface.razor", "@user.Summary.UserPrincipalName")]
    [InlineData("AdminGroupSurface.razor", "group.IsSecurity ? \"Security\" : \"Distribution\"")]
    public void The_framed_cards_guard_their_buttons_with_the_line_saying_who_they_act_on(string file, string identity)
    {
        var text = File.ReadAllText(Path.Combine(Root(), "Components", "Admin", file));
        var region = text.IndexOf("data-guard-region", StringComparison.Ordinal);
        Assert.True(region >= 0, file);
        var line = text.IndexOf(identity, region, StringComparison.Ordinal);
        Assert.True(line > region, file);
        // The group card has no guarded button today; one added later lands in the same region.
        var firstGuard = text.IndexOf("data-guard=\"", region, StringComparison.Ordinal);
        if (firstGuard < 0)
        {
            return;
        }

        Assert.True(firstGuard > line, file);
        // The region's div is still open at the first guarded button.
        var between = text[text.LastIndexOf("<div", region, StringComparison.Ordinal)..firstGuard];
        Assert.True(Regex.Count(between, "<div\\b") > Regex.Count(between, "</div>"), file);
    }

    // A quoted attribute is one unit, so the ">" of a lambda (OnClick="() => RemoveAsync(x)") doesn't end the tag early and
    // hide the handler, or a data-guard after it.
    [Fact]
    public void A_lambda_handler_is_read_whole_and_one_with_no_guard_is_found()
    {
        const string unguarded = "<MudButton Color=\"Color.Error\" OnClick=\"() => RemoveAsync(member)\" Disabled=\"@(_count > 0)\">Remove</MudButton>";
        const string guarded = "<MudButton OnClick=\"() => RemoveAsync(member)\" data-guard=\"admin\">Remove</MudButton>";

        var tag = Tag().Match(unguarded);
        Assert.Equal(unguarded[..unguarded.IndexOf(">Remove", StringComparison.Ordinal)] + ">", tag.Value);
        Assert.Equal("() => RemoveAsync(member)", Handler().Match(tag.Value).Groups["value"].Value);
        Assert.DoesNotContain("data-guard", tag.Value, StringComparison.Ordinal);
        Assert.Contains("data-guard", Tag().Match(guarded).Value, StringComparison.Ordinal);
    }

    // A confirm on the way to a sensitive change is asked with GuardedConfirmDialog, so its yes has the same pass and dwell
    // as the button that opened it; a plain message box doesn't. "Sign in again" only goes to the sign-in page, so it's not one.
    [Fact]
    public void Every_confirm_on_the_way_to_a_sensitive_change_is_guarded()
    {
        var root = Root();
        var sensitive = SensitiveMethods(root);
        var plain = AllMethods(root)
            .Where(method => sensitive.Contains((method.Type, method.Name)) &&
                Regex.Matches(method.Body, @"ShowMessageBoxAsync\((?:[^;])*?;").Any(box => !box.Value.Contains("yesText: \"Sign in again\"", StringComparison.Ordinal)))
            .Select(method => $"{method.Type}.{method.Name}")
            .Distinct(StringComparer.Ordinal)
            .ToList();

        Assert.True(plain.Count == 0, "Use GuardedConfirmDialog.AskAsync for: " + string.Join(", ", plain));
        Assert.Contains(("BrokerConnectionSettings", "UnpairAsync"), sensitive);
        Assert.Contains(("DirectLdapConnectionSettings", "StopAsync"), sensitive);
    }

    [Fact]
    public void The_scan_finds_the_sensitive_methods_it_should()
    {
        var names = SensitiveMethods(Root()).Select(method => method.Name).ToHashSet(StringComparer.Ordinal);
        // A broker change, a portal-local change, and one reached only through another method.
        foreach (var name in new[] { "SetPersonKindAsync", "FetchSiteIconAsync", "AuthorizeAsync" })
        {
            Assert.True(names.Contains(name), name);
        }

        Assert.DoesNotContain("GetCapabilitiesAsync", names);
    }

    private static string FormBody(string text, int start)
    {
        var end = text.IndexOf("</form>", start, StringComparison.OrdinalIgnoreCase);
        var endEdit = text.IndexOf("</EditForm>", start, StringComparison.Ordinal);
        var stop = new[] { end, endEdit }.Where(index => index > 0).DefaultIfEmpty(text.Length).Min();
        return text[start..stop];
    }

    [GeneratedRegex(@"(?:private|public|internal|protected)[^;{}()=]*?\b(?:Task(?:<[^{};=]*?>)?|void|ValueTask(?:<[^{};=]*?>)?|bool)\s+(?<name>[A-Z]\w*)\s*(?:<[\w\s,]+>)?\s*\(", RegexOptions.Singleline)]
    private static partial Regex Declaration();

    [GeneratedRegex(@"\b[A-Z]\w*Operations\.[A-Z]\w*\b")]
    private static partial Regex Constant();

    [GeneratedRegex(@"(?:\b(?<receiver>[A-Za-z_]\w*)\s*\??\.\s*(?<name>[A-Z]\w*)|(?<![\w"".])(?<name>[A-Z]\w*))\s*(?:<[^()<>]*>)?\s*\(")]
    private static partial Regex Calls();

    // "@inject AdminClient Admin", "[Inject] private AdminClient Admin { get; set; }", "(AdminClient admin, ...", "private readonly AdminClient _admin;".
    [GeneratedRegex(@"(?:@inject\s+(?<type>[\w.]+)\s+(?<name>\w+))|(?:\b(?<type>[A-Z][\w.]*)\??\s+(?<name>[A-Za-z_]\w*)\s*(?=[,);=]|\{\s*get))")]
    private static partial Regex Receiver();

    [GeneratedRegex(@"^\s*[A-Z]\w*\s*$")]
    private static partial Regex MethodGroup();

    // Components and elements that take a click or a submit.
    [GeneratedRegex(@"<(?:button|form|EditForm|Mud\w*Button|MudMenuItem|MudChip|MudListItem|MudFab|MudSwitch|MudCheckBox)\b(?:[^<>""]|""[^""]*"")*>", RegexOptions.Singleline)]
    private static partial Regex Tag();

    [GeneratedRegex(@"(?:@onclick|OnClick|@onsubmit|OnSubmit|OnValidSubmit|ValueChanged|CheckedChanged)\s*=\s*""(?<value>[^""]*)""", RegexOptions.Singleline)]
    private static partial Regex Handler();

    [GeneratedRegex(@"\bid=""(?<id>[^""@]+)""")]
    private static partial Regex FormId();

    [GeneratedRegex(@"^<(?:form|EditForm)\b")]
    private static partial Regex FormTag();
}
