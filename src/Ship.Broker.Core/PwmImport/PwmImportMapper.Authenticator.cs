using Ship.Broker.Core.Authenticator;
using Ship.Channel;

namespace Ship.Broker.Core.PwmImport;

public static partial class PwmImportMapper
{
    private const string AuthenticatorArea = "Authenticator app";

    private const string AuthenticatorRecoveryNote =
        "It needs authenticator apps turned on (under Authenticator app), and only counts for people who have one set up in SHIP.";

    /// <summary>
    /// PWM's authenticator app (OTP) settings, as SHIP's Authenticator section. Never the secrets themselves: SHIP reads
    /// those from the directory as people sign in, and only when its own checks allow it.
    /// </summary>
    private static void MapAuthenticator(Context context)
    {
        const string section = AuthenticatorPolicy.SectionName;
        var (enabled, _) = context.Flag("otp.enabled", AuthenticatorArea, pwmDefault: false);
        if (enabled is not true)
        {
            return;
        }

        context.Propose(section, nameof(AuthenticatorPolicy.Enabled), true, "otp.enabled");
        if (context.Find("otp.secret.allowSetup.queryMatch", AuthenticatorArea) is { } who &&
            context.Json(who, AuthenticatorArea) is var permissions &&
            (permissions.Count == 0 || permissions.All(permission => PwmJson.Text(permission.Node, "type") != "ldapAllUsers")))
        {
            context.Note(AuthenticatorArea, who.Name, null, "PWM only let some people set up an authenticator app; SHIP lets everyone who signs in.");
        }

        var (codes, _) = context.Number("otp.secret.recoveryCodes", AuthenticatorArea, pwmDefault: 5);
        if (codes is >= 0 and <= 20)
        {
            context.Propose(section, nameof(AuthenticatorPolicy.RecoveryCodes), (int)codes.Value, "otp.secret.recoveryCodes");
        }
        else if (codes is not null)
        {
            context.Note(AuthenticatorArea, "otp.secret.recoveryCodes", codes.Value.ToString(System.Globalization.CultureInfo.InvariantCulture), "SHIP makes up to 20 recovery codes.");
        }

        if (context.Text("otp.forceSetup", AuthenticatorArea)?.Trim() is { } force && force != "SKIP")
        {
            context.Note(AuthenticatorArea, "otp.forceSetup", force,
                "SHIP has people set one up while signing in when it's required (Ask for a code when signing in: Required for everyone), which also asks for a code at every sign-in. Choose that under Authenticator app if you want it.");
        }

        if (context.Text("otp.secret.identifier", AuthenticatorArea) is { } identifier)
        {
            context.Note(AuthenticatorArea, "otp.secret.identifier", identifier, "SHIP names each authenticator after the person's sign-in name, next to Name shown in the app.");
        }

        MapAuthenticatorStorage(context);
    }

    /// <summary>
    /// Where PWM kept the secrets. Only PWM's unencrypted LDAP attribute can carry authenticators over, and even then it's not
    /// picked: PWM usually wrote it as the user, and SHIP refuses authenticator sign-ins for anyone who can write it.
    /// </summary>
    private static void MapAuthenticatorStorage(Context context)
    {
        const string section = AuthenticatorPolicy.SectionName;
        var read = context.Text("otp.secret.readPreference", AuthenticatorArea)?.Trim() ?? "LDAP";
        var write = context.Text("otp.secret.writePreference", AuthenticatorArea)?.Trim() ?? "LDAP";
        var (encrypted, _) = context.Flag("otp.secret.encrypt", AuthenticatorArea, pwmDefault: false);
        if (context.Text("otp.secret.storageFormat", AuthenticatorArea) is { } format)
        {
            context.Note(AuthenticatorArea, "otp.secret.storageFormat", format, "SHIP reads all of PWM's formats.", PwmImportNoteKind.AlreadyMatches);
        }

        if (!read.StartsWith("LDAP", StringComparison.Ordinal) || !write.StartsWith("LDAP", StringComparison.Ordinal))
        {
            context.Note(AuthenticatorArea, "otp.secret.readPreference", read,
                "PWM kept authenticators in its own database, which SHIP can't read. People set up their authenticator app again in SHIP.");
            return;
        }

        if (encrypted is not false)
        {
            context.Note(AuthenticatorArea, "otp.secret.encrypt", encrypted is true ? "On" : null,
                "PWM encrypted the secrets with its own key, which SHIP never imports, so SHIP can't read them. People set up their authenticator app again in SHIP.");
            return;
        }

        var attribute = context.Has("otp.secret.ldap.attribute") ? context.Text("otp.secret.ldap.attribute", AuthenticatorArea)?.Trim() : AuthenticatorPolicy.DefaultAttribute;
        if (attribute is not { Length: > 0 } || !AttributeName().IsMatch(attribute))
        {
            context.Note(AuthenticatorArea, "otp.secret.ldap.attribute", attribute, "This isn't an attribute SHIP can use.");
            return;
        }

        const string note =
            "Keeps the authenticator apps people set up in PWM working. PWM usually saved this attribute as the user, so first make sure users can't write it themselves: SHIP refuses authenticator sign-ins for anyone who can. Not available in direct LDAP mode.";
        string[] from = ["otp.secret.readPreference", "otp.secret.writePreference", "otp.secret.encrypt"];
        context.Propose(new PwmProposal(section, nameof(AuthenticatorPolicy.Storage), nameof(AuthenticatorStorage.DirectoryAttribute), from) { Note = note, Recommended = false });
        context.Propose(new PwmProposal(section, nameof(AuthenticatorPolicy.Attribute), attribute, ["otp.secret.ldap.attribute"]) { Note = note, Recommended = false });
    }
}
