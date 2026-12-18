using System.Globalization;
using System.Net.Mail;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Ship.Broker.Core.Mail;
using Ship.Channel;

namespace Ship.Broker.Core.PwmImport;

public static partial class PwmImportMapper
{
    /// <summary>The largest logo the portal keeps (it checks again when saving).</summary>
    public const int MaxLogoBytes = 256 * 1024;

    private const int MaxSiteNameLength = 40;
    private const string DisplayBundle = "password.pwm.i18n.Display";

    private static void MapMail(Context context)
    {
        const string section = MailPolicy.SectionName;
        if (context.Text("email.smtp.address", MailArea)?.Trim() is { Length: > 0 } host)
        {
            if (host.Length <= 253 && HostName().IsMatch(host))
            {
                context.Propose(section, nameof(MailPolicy.Host), host, "email.smtp.address");
            }
            else
            {
                context.Note(MailArea, "email.smtp.address", host, "This isn't a server name SHIP can use.");
            }
        }

        var (port, _) = context.Number("email.smtp.port", MailArea, pwmDefault: null);
        if (port is { } number)
        {
            if (number is >= 1 and <= 65535)
            {
                context.Propose(section, nameof(MailPolicy.Port), (int)number, "email.smtp.port");
            }
            else
            {
                context.Note(MailArea, "email.smtp.port", number.ToString(CultureInfo.InvariantCulture), "This isn't a port number.");
            }
        }

        if (context.Text("email.smtp.type", MailArea)?.Trim() is { } type)
        {
            switch (type)
            {
                case "START_TLS":
                    context.Propose(section, nameof(MailPolicy.Security), nameof(MailSecurity.StartTls), "email.smtp.type");
                    break;
                case "SMTPS":
                    context.Propose(section, nameof(MailPolicy.Security), nameof(MailSecurity.SslOnConnect), "email.smtp.type");
                    break;
                case "SMTP":
                    context.Propose(new PwmProposal(section, nameof(MailPolicy.Security), nameof(MailSecurity.None), ["email.smtp.type"])
                    {
                        Note = "PWM sent mail without encryption, and SHIP would too, so it isn't picked. Use STARTTLS if your mail server offers it.",
                        Recommended = false,
                    });
                    break;
                default:
                    context.Note(MailArea, "email.smtp.type", type, "SHIP doesn't know this kind of connection.");
                    break;
            }
        }

        if (context.Text("email.default.fromAddress", MailArea)?.Trim() is { Length: > 0 } from)
        {
            if (from.Length <= 320 && !from.Any(char.IsControl) && MailAddress.TryCreate(from, out var address) && address.Address.Length <= 320)
            {
                context.Propose(section, nameof(MailPolicy.From), address.Address, "email.default.fromAddress");
                if (address.DisplayName is { Length: > 0 and <= 100 } name)
                {
                    context.Propose(section, nameof(MailPolicy.FromName), name, "email.default.fromAddress");
                }
            }
            else
            {
                context.Note(MailArea, "email.default.fromAddress", from, "This isn't an email address SHIP can send from.");
            }
        }

        if (context.Text("email.smtp.username", MailArea)?.Trim() is { Length: > 0 } username)
        {
            if (username.Length <= 320 && !username.Any(char.IsControl))
            {
                context.Propose(section, nameof(MailPolicy.Username), username, "email.smtp.username");
            }
            else
            {
                context.Note(MailArea, "email.smtp.username", null, "This isn't a username SHIP can use.");
            }
        }

        if (context.Find("email.smtp.serverCerts", MailArea) is { } certificates)
        {
            context.Note(MailArea, certificates.Name, null, "SHIP checks the mail server's certificate against the certificates the domain controller trusts.");
        }
    }

    private static void MapBranding(Context context)
    {
        const string section = PwmImportChange.BrandingSection;
        if (context.Bundle(DisplayBundle, "Title_Application")?.Trim() is { Length: > 0 } title)
        {
            if (title.Length <= MaxSiteNameLength && !title.Any(char.IsControl))
            {
                context.Propose(section, "SiteName", title, "Display text: Title_Application");
            }
            else
            {
                context.Note(GeneralArea, "Display text: Title_Application", title, $"SHIP's site name can be at most {MaxSiteNameLength} characters, on one line.");
            }
        }

        if (context.Text("display.css.customStyle", GeneralArea) is { Length: > 0 } css)
        {
            var used = false;
            if (BackgroundColor().Match(css) is { Success: true } color)
            {
                var hex = color.Groups["hex"].Value;
                hex = hex.Length == 3 ? string.Concat(hex.Select(c => $"{c}{c}")) : hex;
                context.Propose(new PwmProposal(section, "AccentColor", "#" + hex.ToLowerInvariant(), ["display.css.customStyle"])
                {
                    Note = "The first background color in PWM's custom CSS. Check how it looks under General.",
                });
                used = true;
            }

            if (DataLogo().Match(css) is { Success: true } data)
            {
                used = true;
                if (Logo(data.Groups["data"].Value) is { } logo)
                {
                    context.Propose(new PwmProposal(section, "Logo", Convert.ToBase64String(logo), ["display.css.customStyle"])
                    {
                        Note = "An image built into PWM's custom CSS.",
                    });
                }
                else
                {
                    context.Note(GeneralArea, "display.css.customStyle", null,
                        $"The image in PWM's custom CSS isn't a PNG, JPEG or WebP of up to {MaxLogoBytes / 1024} KB, so it can't be the logo.");
                }
            }
            else if (LinkedImage().Match(css) is { Success: true } link)
            {
                used = true;
                context.Note(GeneralArea, "display.css.customStyle", link.Groups["url"].Value,
                    "SHIP doesn't download images from other sites. Save this image and upload it as the logo under General.");
            }

            if (!used)
            {
                context.Note(GeneralArea, "display.css.customStyle", null, "SHIP doesn't use custom CSS. Choose an accent color and logo under General.");
            }
        }

        foreach (var key in new[] { "interface.theme", "display.css.customStyleLocation", "display.css.customMobileStyle", "display.css.customMobileStyleLocation", "display.custom.resourceBundle", "display.js.custom" })
        {
            if (context.Find(key, GeneralArea) is { } setting)
            {
                context.Note(GeneralArea, setting.Name, key.EndsWith("Location", StringComparison.Ordinal) && setting.Values.Count > 0 ? setting.Values[0].Text : null,
                    "SHIP has its own look. Choose a site name, accent color and logo under General.");
            }
        }
    }

    private static void MapPasswordRules(Context context)
    {
        var source = context.Text("password.policy.source", PasswordsArea)?.Trim();
        if (source == "LDAP")
        {
            context.Note(PasswordsArea, "password.policy.source", source, "SHIP uses the domain's own password policy too.", PwmImportNoteKind.AlreadyMatches);
        }
        else if (source is not null)
        {
            context.Note(PasswordsArea, "password.policy.source", source,
                "SHIP checks new passwords against the domain's own password policy, plus its own rules under Settings, Password rules (a longer minimum length, banned words, names, breached passwords). Set complexity in Group Policy, or with a fine-grained password policy.");
        }

        foreach (var setting in context.Starting("password.policy.").Where(setting => setting.Key != "password.policy.source").ToList())
        {
            context.Find(setting.Key, PasswordsArea);
            if (setting.Key is "password.policy.queryMatch" or "password.policy.changeMessage" or "password.policy.ruleText")
            {
                continue;
            }

            context.Note(PasswordsArea, setting.Name, setting.Values.Count == 1 ? setting.Values[0].Text : null,
                "SHIP checks new passwords against the domain's password policy (shown as a checklist) and its own rules under Settings, Password rules (a longer minimum length, banned words, names, repeated characters, strength, breached passwords). Set this there, or in Group Policy or a fine-grained password policy, if you need it.");
        }
    }

    private static void MapSignIn(Context context)
    {
        var (idle, _) = context.Number("idleTimeoutSeconds", SignInArea, pwmDefault: null);
        if (idle is { } seconds)
        {
            var minutes = seconds / 60.0;
            var shown = minutes == Math.Floor(minutes)
                ? string.Create(CultureInfo.InvariantCulture, $"{minutes:0} minutes")
                : string.Create(CultureInfo.InvariantCulture, $"{seconds} seconds");
            if (seconds == 30 * 60)
            {
                context.Note(SignInArea, "idleTimeoutSeconds", shown, "SHIP signs people out after 30 minutes without activity too.", PwmImportNoteKind.AlreadyMatches);
            }
            else
            {
                context.Note(SignInArea, "idleTimeoutSeconds", shown, "SHIP signs people out after 30 minutes without activity; that can't be changed yet.");
            }
        }

        foreach (var key in new[] { "pwm.selfURL", "pwm.siteURL" })
        {
            if (context.Text(key, SignInArea) is { } url)
            {
                context.Note(SignInArea, key, url, "SHIP takes its address from the requests your reverse proxy forwards.");
            }
        }
    }

    /// <summary>A PNG, JPEG or WebP image from a data URL's base64, or null when it isn't one or is too large.</summary>
    private static byte[]? Logo(string base64)
    {
        var text = string.Concat(base64.Where(c => !char.IsWhiteSpace(c)));
        if (text.Length > (MaxLogoBytes + 2) / 3 * 4)
        {
            return null;
        }

        var bytes = new byte[text.Length / 4 * 3];
        if (!Convert.TryFromBase64String(text, bytes, out var written))
        {
            return null;
        }

        var image = bytes.AsSpan(0, written);
        var isImage = image.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) ||
                      image.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) ||
                      (image.Length > 12 && image[..4].SequenceEqual("RIFF"u8) && image[8..12].SequenceEqual("WEBP"u8));
        return isImage && written <= MaxLogoBytes ? image.ToArray() : null;
    }

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex HostName();

    [GeneratedRegex(@"background(?:-color)?\s*:\s*#(?<hex>[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b", RegexOptions.CultureInvariant)]
    private static partial Regex BackgroundColor();

    [GeneratedRegex(@"url\(\s*['""]?data:image/(?:png|jpeg|jpg|webp);base64,(?<data>[A-Za-z0-9+/=\s]{1,400000})['""]?\s*\)", RegexOptions.CultureInvariant)]
    private static partial Regex DataLogo();

    [GeneratedRegex(@"url\(\s*['""]?(?<url>https?://[^'""()\s]{1,500})", RegexOptions.CultureInvariant)]
    private static partial Regex LinkedImage();
}
