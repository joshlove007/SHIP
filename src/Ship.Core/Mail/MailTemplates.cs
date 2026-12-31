namespace Ship.Core.Mail;

/// <summary>
/// The emails SHIP sends, with their default wording. Admins change the subject and the text in Settings (Emails); the
/// broker fills in the placeholders and keeps SHIP's own layout (<see cref="MailTemplateText"/>). The portal uses the same
/// catalog for the preview, so it shows what the broker sends.
/// </summary>
public static class MailTemplates
{
    /// <summary>The policy.json section that holds the changed wording.</summary>
    public const string SectionName = "MailTemplates";

    /// <summary>The Settings action that sends a test of one email (its name as input) to the admin's own address.</summary>
    public const string TestActionKey = "send-test";

    public const int MaxSubjectLength = 200;

    public const int MaxBodyLength = 4000;

    public const string DisplayName = "DisplayName";
    public const string Username = "Username";
    public const string PortalAddress = "PortalAddress";
    public const string Code = "Code";
    public const string ExpiresIn = "ExpiresIn";
    public const string When = "When";
    public const string How = "How";
    public const string WrongAnswers = "WrongAnswers";
    public const string PausedFor = "PausedFor";
    public const string Change = "Change";
    public const string Admin = "Admin";
    public const string NextStep = "NextStep";
    public const string SignInNames = "SignInNames";
    public const string Event = "Event";
    public const string What = "What";
    public const string Advice = "Advice";
    public const string ResetLink = "ResetLink";
    public const string ContactText = "ContactText";
    public const string Helpdesk = "Helpdesk";
    public const string PasswordLink = "PasswordLink";
    public const string ExpiresAt = "ExpiresAt";
    public const string SecureLink = "SecureLink";
    public const string LastSignIn = "LastSignIn";
    public const string Action = "Action";
    public const string ActsOn = "ActsOn";
    public const string Found = "Found";
    public const string Summary = "Summary";
    public const string ReviewLink = "ReviewLink";
    public const string Days = "Days";
    public const string ExpiresOn = "ExpiresOn";
    public const string ChangePasswordLink = "ChangePasswordLink";

    /// <summary>What the preview shows for <c>{PortalAddress}</c> until one is set.</summary>
    public const string SamplePortalAddress = "https://ship.example.com";

    private const string NeverShare = "Never share this code with anyone; nobody from IT will ask for it.";

    private static readonly MailPlaceholder DisplayNameValue = new(DisplayName, "The person's display name", "Jane Doe");
    private static readonly MailPlaceholder UsernameValue = new(Username, "Their username", "jane.doe");
    private static readonly MailPlaceholder PortalAddressValue = new(PortalAddress, "SHIP's address, set above", SamplePortalAddress, Link: true);
    private static readonly MailPlaceholder CodeValue = new(Code, "The one-time code", "12345678", Highlight: true, Secret: true);
    private static readonly MailPlaceholder ExpiresInValue = new(ExpiresIn, "How long the code works, such as \"15 minutes\"", "15 minutes");
    private static readonly MailPlaceholder HelpdeskValue = new(Helpdesk, "The display name of the helpdesk user", "Kim Helpdesk");
    private static readonly MailPlaceholder WhenValue = new(When, "When it happened, in UTC", "2026-12-18 14:30 UTC");

    // "Wasn't me": a link of the account's own that signs it out of SHIP everywhere. Empty, and its paragraph left out, when
    // those links are off (Settings, Wasn't me links) or there's no portal address.
    private static readonly MailPlaceholder SecureLinkValue = new(
        SecureLink, "A \"Wasn't me\" link that signs the account out of SHIP everywhere (shown as a button; left out when those links are off)",
        SamplePortalAddress + "/secure-account?t=sample", Link: true, Secret: true, ButtonText: "Wasn't you? Secure your account");

    private const string SecureLinkParagraph = "\n\n{SecureLink}";

    public static IReadOnlyList<MailTemplate> All { get; } =
    [
        new(
            MailTemplateKind.RecoveryCode,
            "Password reset code",
            "Sent to the recovery email when someone starts resetting a forgotten password.",
            "Your password reset code",
            "Hi {DisplayName},\n\n" +
            "Someone asked to reset the password of the account {Username}. If that was you, enter this code on the password reset page:\n\n" +
            "{Code}\n\n" +
            "The code works once and expires in {ExpiresIn}.\n\n" +
            $"If you didn't ask for this, you can ignore this email: your password hasn't changed. {NeverShare}",
            [DisplayNameValue, UsernameValue, CodeValue, ExpiresInValue, PortalAddressValue],
            [Code]),
        new(
            MailTemplateKind.PasswordResetNotice,
            "Password reset notice",
            "Sent to the recovery email after a forgotten password was reset.",
            "Your password was reset",
            "Hi {DisplayName},\n\n" +
            "The password of the account {Username} was reset on {When} {How}.\n\n" +
            "If that was you, there's nothing else to do. If it wasn't, contact your administrator right away." + SecureLinkParagraph,
            [DisplayNameValue, UsernameValue, WhenValue, new(How, "How it was proven, such as \"using a code sent to this address\"", "using a code sent to this address"), PortalAddressValue, SecureLinkValue],
            []),
        new(
            MailTemplateKind.WrongAnswersNotice,
            "Wrong security answers",
            "Sent to the recovery email when answers are paused after too many wrong ones.",
            "Wrong answers to your security questions",
            "Hi {DisplayName},\n\n" +
            "Someone answered the security questions of the account {Username} wrong {WrongAnswers} times while trying to reset its password. Answers are refused for the next {PausedFor}.\n\n" +
            "If that was you, wait and try again. If it wasn't, your password hasn't changed, but contact your administrator: someone may be trying to get into your account." + SecureLinkParagraph,
            [DisplayNameValue, UsernameValue, new(WrongAnswers, "How many answers were wrong", "5"), new(PausedFor, "How long answers are refused, such as \"15 minutes\"", "15 minutes"), PortalAddressValue, SecureLinkValue],
            []),
        new(
            MailTemplateKind.UsernameReminder,
            "Username reminder",
            "Sent to the recovery email from \"Forgot your username?\" on the sign-in page.",
            "Your username",
            "Hi {DisplayName},\n\n" +
            "Someone asked for the username of the account that uses this address as its recovery email. Your username is:\n\n" +
            "{Username}\n\n" +
            "You can sign in with {SignInNames}.\n\n" +
            "If you didn't ask for this, you can ignore this email: nothing about your account has changed.",
            [DisplayNameValue, UsernameValue with { Highlight = true }, new(SignInNames, "Every name they can sign in with", "jane.doe or jane.doe@example.com"), PortalAddressValue],
            [Username]),
        new(
            MailTemplateKind.RecoveryEmailCode,
            "Recovery email confirmation code",
            "Sent to a new recovery email someone enters in My profile, to confirm it.",
            "Confirm your new recovery email",
            "Hi {DisplayName},\n\n" +
            "You asked to use this address as the recovery email of the account {Username}. To confirm it, enter this code in My profile:\n\n" +
            "{Code}\n\n" +
            "The code works once and expires in {ExpiresIn}.\n\n" +
            $"If you didn't ask for this, you can ignore this email: nothing changes until the code is entered. {NeverShare}",
            [DisplayNameValue, UsernameValue, CodeValue, ExpiresInValue, PortalAddressValue],
            [Code]),
        new(
            MailTemplateKind.RecoveryEmailChanged,
            "Recovery email changed",
            "Sent to the old recovery email when it's changed or removed in My profile.",
            "Your recovery email was changed",
            "Hi {DisplayName},\n\n" +
            "{Change}\n\n" +
            "If that was you, there's nothing else to do. If it wasn't, someone may be using your account: change your password and contact your administrator right away." + SecureLinkParagraph,
            [
                DisplayNameValue, UsernameValue, WhenValue,
                new(Change, "What changed, in a sentence: the new address (partly hidden), or that it was removed",
                    "The recovery email of the account jane.doe was changed on 2026-12-18 14:30 UTC. Password reset codes now go to j***@example.net instead of this address."),
                PortalAddressValue,
                SecureLinkValue,
            ],
            []),
        new(
            MailTemplateKind.RegistrationCode,
            "Account registration code",
            "Sent to the recovery email someone enters while creating an account.",
            "Your code to create an account",
            "Hi,\n\n" +
            "Someone is creating an account and gave this address as its recovery email. If that was you, enter this code on the Create an account page:\n\n" +
            "{Code}\n\n" +
            "The code works once and expires in {ExpiresIn}.\n\n" +
            $"If it wasn't you, you can ignore this email: no account is created and this address isn't used. {NeverShare}",
            [CodeValue, ExpiresInValue, PortalAddressValue],
            [Code]),
        new(
            MailTemplateKind.AdminPasswordReset,
            "Password reset by an administrator",
            "Sent to a user after an admin reset their password in the console. It never contains the password.",
            "Your password was reset by an administrator",
            "Hi {DisplayName},\n\n" +
            "An administrator ({Admin}) reset the password of the account {Username} on {When}. This email doesn't contain the new password: you get it from them. {NextStep}\n\n" +
            "If you didn't expect this, contact your administrator right away, and don't give your password to anyone who asks for it." + SecureLinkParagraph,
            [
                DisplayNameValue, UsernameValue, WhenValue, new(Admin, "The admin's display name", "Kim Helpdesk"),
                new(NextStep, "\"When you sign in with it, you'll be asked to choose your own.\" when they must, otherwise nothing",
                    "When you sign in with it, you'll be asked to choose your own."),
                PortalAddressValue,
                SecureLinkValue,
            ],
            []),
        new(
            MailTemplateKind.SecurityNotice,
            "Security notice",
            "Sent after a change to an account its owner should know about: a new password, recovery email, mobile phone, authenticator app or security questions, an unlock, a lockout or a sign-in from a new browser. Settings, Notifications says which.",
            "{Event}",
            "Hi {DisplayName},\n\n" +
            "{What}\n\n" +
            "{Advice}\n\n" +
            "{ResetLink}\n\n" +
            "{ContactText}" + SecureLinkParagraph,
            [
                DisplayNameValue, UsernameValue, WhenValue,
                new(Event, "What happened, in a few words, such as \"Your password was changed\"", "Your password was changed"),
                new(What, "What happened, in a sentence: to which account, when, and from where or by whom",
                    "The password of your account jane.doe was changed on 2026-12-18 14:30 UTC from 203.0.113.5."),
                new(Advice, "What to do if it wasn't them",
                    "If that was you, there's nothing else to do. If it wasn't, someone may be using your account: change your password right away (or reset it if you can't sign in) and contact your administrator."),
                new(ResetLink, "The portal's Forgot password page, for changes they made themselves (otherwise nothing)", SamplePortalAddress + "/forgot", Link: true),
                new(ContactText, "The contact line from Settings, Notifications (or nothing)", "Call the help desk on 555-0100."),
                PortalAddressValue,
                SecureLinkValue,
            ],
            [What]),
        new(
            MailTemplateKind.HelpdeskCode,
            "Helpdesk verification code",
            "Sent to the recovery email when the helpdesk checks who they're talking to; the user reads the code back to them.",
            "Your helpdesk verification code",
            "Hi {DisplayName},\n\n" +
            "{Helpdesk} from the helpdesk wants to check it's really you they're talking to about the account {Username}. If you're talking to them right now, read them this code:\n\n" +
            "{Code}\n\n" +
            "It works once and expires in {ExpiresIn}.\n\n" +
            "If you didn't contact the helpdesk, don't give this code to anyone, and tell your administrator: someone may be pretending to be you.",
            [DisplayNameValue, UsernameValue, HelpdeskValue, CodeValue, ExpiresInValue, PortalAddressValue],
            [Code]),
        new(
            MailTemplateKind.HelpdeskLink,
            "Helpdesk password link",
            "Sent to the recovery email when the helpdesk sends a link to choose a new password. The link works once.",
            "Choose a new password",
            "Hi {DisplayName},\n\n" +
            "{Helpdesk} from the helpdesk sent you a link to choose a new password for the account {Username}.\n\n" +
            "{PasswordLink}\n\n" +
            "It works once, until {ExpiresAt}. Nobody else, not even the helpdesk, will know the password you choose.\n\n" +
            "If you didn't ask the helpdesk for this, don't open the link, and tell your administrator.",
            [
                DisplayNameValue, UsernameValue, HelpdeskValue,
                new(PasswordLink, "The link to choose a new password (shown as a button)", SamplePortalAddress + "/helpdesk/password?t=sample", Link: true, Secret: true, ButtonText: "Choose a new password"),
                new(ExpiresAt, "Until when the link works, in UTC", "2026-12-19 14:30 UTC"),
                PortalAddressValue,
            ],
            [PasswordLink]),
        new(
            MailTemplateKind.StaleAccountWarning,
            "Account about to be disabled or moved",
            "Sent to someone whose account nobody has signed in to for a long time, before a scheduled stale account cleanup disables or moves it. Signing in before then keeps it.",
            "Your account {Username} will be {Action} soon",
            "Hi {DisplayName},\n\n" +
            "Nobody has signed in to the account {Username} {LastSignIn}. Accounts nobody uses are easy to take over unnoticed, so it will be {Action} on {ActsOn}.\n\n" +
            "If you still need it, just sign in before then and nothing changes. If you don't, there's nothing to do.\n\n" +
            "{ContactText}",
            [
                DisplayNameValue, UsernameValue,
                new(LastSignIn, "Since when nobody signed in, such as \"since 2026-08-01\" or \"since it was created\"", "since 2026-08-01"),
                new(Action, "What will happen, such as \"disabled\"", "disabled"),
                new(ActsOn, "The day it happens at the earliest, in UTC", "2027-01-02"),
                new(ContactText, "The contact line from Settings, Notifications (or nothing)", "Call the help desk on 555-0100."),
                PortalAddressValue,
            ],
            [ActsOn]),
        new(
            MailTemplateKind.CleanupReport,
            "Stale accounts to review",
            "Sent to the admins listed in Settings, Stale account cleanup, after each scheduled run, with a link to its report.",
            "Stale account cleanup: {Found} found",
            "Hello,\n\n" +
            "The stale account cleanup that ran on {When} found {Found}. {Summary}\n\n" +
            "{ReviewLink}\n\n" +
            "The report opens in the directory admin console, where you see the accounts you can read and can act on them.",
            [
                WhenValue,
                new(Found, "How many stale accounts it found, such as \"12 stale accounts\"", "12 stale accounts"),
                new(Summary, "What the run did, in a sentence", "Nothing was changed: scheduled runs only report here."),
                new(ReviewLink, "The link to the run's report (shown as a button; left out without a portal address)", SamplePortalAddress + "/admin/stale/runs/sample", Link: true, ButtonText: "Review the report"),
                PortalAddressValue,
            ],
            []),
        new(
            MailTemplateKind.PasswordExpiryReminder,
            "Password expiry reminder",
            "Sent before someone's password expires, when reminders are on in Settings, Notifications (which also says how many days before).",
            "Your password expires {When}",
            "Hi {DisplayName},\n\n" +
            "The password of your account {Username} expires {When} ({ExpiresOn}). Change it before then so you can keep signing in.\n\n" +
            "{ChangePasswordLink}\n\n" +
            "If you've already changed it, you can ignore this email.",
            [
                DisplayNameValue, UsernameValue,
                new(When, "How soon it expires: \"within a day\" or \"in 3 days\"", "in 3 days"),
                new(Days, "How many days are left, such as \"3\"", "3"),
                new(ExpiresOn, "When it expires, in UTC", "2026-12-20 08:00 UTC"),
                new(ChangePasswordLink, "The portal's Change password page (shown as a button)", SamplePortalAddress + "/password", Link: true, ButtonText: "Change your password"),
                PortalAddressValue,
            ],
            [ChangePasswordLink]),
        new(
            MailTemplateKind.RegistrationWaiting,
            "New account waiting for approval",
            "Sent to the addresses listed in Settings, Self-registration, when someone creates an account that waits for approval.",
            "A new account is waiting for approval",
            "Hello,\n\n" +
            "Someone created an account and it's waiting for an administrator to approve or decline it.\n\n" +
            "{ReviewLink}",
            [
                new(ReviewLink, "The link to the console's Pending accounts page (shown as a button; left out without a portal address)",
                    SamplePortalAddress + "/admin/registrations", Link: true, ButtonText: "Review it"),
                PortalAddressValue,
            ],
            []),
        new(
            MailTemplateKind.RegistrationApproved,
            "Account approved",
            "Sent to the recovery email of someone whose new account an admin approved.",
            "Your account is ready",
            "Hi {DisplayName},\n\n" +
            "Your account was approved. Sign in as {Username} with the password you chose.\n\n" +
            "{PortalAddress}",
            [DisplayNameValue, UsernameValue, PortalAddressValue],
            []),
        new(
            MailTemplateKind.RegistrationDeclined,
            "Account declined",
            "Sent to the recovery email of someone whose new account an admin declined.",
            "Your account wasn't approved",
            "Hi {DisplayName},\n\n" +
            "The account {Username} you asked for wasn't approved, so you can't sign in with it. Ask your administrator if you think that's a mistake.",
            [DisplayNameValue, UsernameValue, PortalAddressValue],
            []),
    ];

    public static MailTemplate Get(MailTemplateKind kind) =>
        All.FirstOrDefault(template => template.Kind == kind) ?? throw new ArgumentOutOfRangeException(nameof(kind), kind, "Not an email SHIP sends.");

    /// <summary>The email by its name in policy.json (exactly as written, never a number), or null.</summary>
    public static MailTemplate? Find(string? name) =>
        All.FirstOrDefault(template => string.Equals(template.Kind.ToString(), name, StringComparison.Ordinal));
}
