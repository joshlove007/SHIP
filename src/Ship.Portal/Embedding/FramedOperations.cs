using System.Collections.Frozen;
using Ship.Channel;

namespace Ship.Portal.Embedding;

/// <summary>
/// Which broker operations are sensitive submits when SHIP is in a Dock host's frame (Dock 1.6 §12.2, A26): each needs the
/// page's own click guard to have passed for the click behind it (<see cref="FrameGuard"/>). Every operation is in exactly one
/// of the two lists, and a test checks that, so a new one is a choice. Reads, sign-in and the steps of signed-out flows that
/// change nothing on their own are not sensitive; the step that does (a new password, an unlock) is.
/// </summary>
internal static class FramedOperations
{
    public static readonly FrozenSet<string> Sensitive = new[]
    {
        AdminObjectOperations.ChangeAttributes, AdminSecretOperations.RevealBitLocker, AdminQueryOperations.BulkApply,
        AdminObjectOperations.SetComputerEnabled, AdminCreateOperations.Create, AdminDelegationOperations.Apply, AdminDelegationOperations.Remove,
        AdminObjectOperations.ChangeMembership, AdminImportExportOperations.Apply, AdminSecretOperations.ExpireLaps, AdminSecretOperations.RevealLaps,
        AdminLifecycleOperations.ClearDeletionProtection, AdminLifecycleOperations.Delete, AdminLifecycleOperations.Move, AdminLifecycleOperations.Rename,
        PasswordPolicyOperations.ChangeAppliesTo, PasswordPolicyOperations.Change, PasswordPolicyOperations.Create, PasswordPolicyOperations.Delete,
        RecycleBinOperations.Restore, AdminRegistrationOperations.Decide, AdminAccountOperations.Change, AdminOperations.ClearQuestions,
        AdminLifecycleOperations.CopyUser, AdminInviteOperations.Create, AdminInviteOperations.Cancel, AdminOffboardOperations.Apply,
        AdminOffboardOperations.Restore, AdminAccountOperations.ChangeOrganization, AdminOperations.ResetAuthenticator, AdminOperations.ResetPassword,
        AdminOperations.SetEnabled, AdminOperations.SetPersonKind, AdminOperations.SignOutSessions, AdminOperations.Unlock, AdminOperations.RemovePasskeys,
        HelpdeskOperations.RemovePasskeys, BrokerUpdateOperations.Update,
        AuthenticatorOperations.NewRecoveryCodes, AuthenticatorOperations.Remove, AuthenticatorOperations.ConfirmSetup,
        ContactVerificationOperations.ConfirmProfile,
        FamilyOperations.SetParents, FamilyOperations.SetSchedule, FamilyOperations.EndExtension, FamilyOperations.Extend, FamilyOperations.Pause,
        FamilyOperations.ResetPassword,
        HelpdeskOperations.LinkReset, HelpdeskOperations.ClearQuestions, HelpdeskOperations.ResetAuthenticator, HelpdeskOperations.ResetPassword,
        HelpdeskOperations.Unlock,
        OidcOperations.NewClientSecret, OidcOperations.PrepareNextKey, OidcOperations.SwitchKey,
        PasskeyOperations.BeginAdd, PasskeyOperations.CompleteAdd, PasskeyOperations.Remove,
        BrokerOperations.ChangePassword, ProfileOperations.Update, PushChannelOperations.Confirm, PushChannelOperations.Remove, QuestionsOperations.Save,
        RecoveryOperations.Reset, RecoveryOperations.Unlock, RegistrationOperations.Register,
        SettingsOperations.RunAction, SettingsOperations.Reset, SettingsOperations.Update, SetupOperations.ClaimAdmin,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Not sensitive submits: reads; steps that only lead to a guarded one (a preview, sending a code, starting a set-up);
    /// SHIP's own sign-in and the steps of signed-out flows; what the portal sends without a page (OIDC, feeds, alerts); and
    /// a person's own saved queries and photo; signing a back-channel logout token (the portal's background sender, never a page); a paired host's default tab following its welcome (the portal does it by itself).
    /// </summary>
    public static readonly FrozenSet<string> NotSensitive = new[]
    {
        AdminHistoryOperations.ExportActivity, AdminHistoryOperations.Activity, AppAccountOperations.Get, AdminObjectOperations.Attributes,
        AdminSecretOperations.FindBitLocker, AdminSecretOperations.BitLockerKeys, AdminQueryOperations.BulkFinish, AdminQueryOperations.BulkPreview,
        AdminOperations.Capabilities, AdminCreateOperations.CheckNames, AdminCreateOperations.Options, AdminDelegationOperations.Options,
        AdminDelegationOperations.Preview, AdminLifecycleOperations.UpnSuffixes, AdminImportExportOperations.ExportNext, AdminImportExportOperations.Export,
        AdminObjectOperations.LeadsToAdmins, AdminObjectOperations.Members, AdminHistoryOperations.Attributes, AdminHygieneOperations.Run,
        AdminHygieneOperations.Runs, AdminHygieneOperations.Stale, AdminImportExportOperations.Finish, AdminImportExportOperations.Preview,
        AdminImportExportOperations.Options, AdminSecretOperations.Laps, AdminObjectOperations.Children, AdminLifecycleOperations.DeletePreview,
        AdminObjectOperations.Get, AdminObjectOperations.Search, PasswordPolicyOperations.Get, PasswordPolicyOperations.List,
        AdminDelegationOperations.EffectiveAccess, AdminDelegationOperations.Permissions, AdminQueryOperations.Catalog, AdminQueryOperations.Delete,
        AdminQueryOperations.Export, AdminQueryOperations.ExportNext, AdminQueryOperations.Get, AdminQueryOperations.Run, AdminQueryOperations.Save,
        RecycleBinOperations.RestorePreview, RecycleBinOperations.Search, RecycleBinOperations.Status, AdminRegistrationOperations.List,
        AdminReportOperations.Enrollment, AdminReportOperations.Usage, AdminAccountOperations.Get, AdminLifecycleOperations.CopyTemplate,
        AdminOperations.GetUser, AdminLockoutOperations.FindSources, AdminOffboardOperations.Preview, AdminAccountOperations.GetOrganization,
        AdminAccountOperations.PasswordRules, AdminOperations.SearchUsers, AdminLockoutOperations.SignIns, AdminAlertOperations.Offline,
        AppTileOperations.Mine, AppTileOperations.OfUser, EntraOperations.SignIn, EntraOperations.GetSettings, BrokerOperations.SignInWithPassword,
        AuthenticatorOperations.Mine, AuthenticatorOperations.BeginSetup, AuthenticatorOperations.SignInSetup, AuthenticatorOperations.SignInVerify,
        AuthenticatorOperations.StepUp, ContactVerificationOperations.SendProfileCode, ContactVerificationOperations.ConfirmRegistration,
        ContactVerificationOperations.SendRegistrationCode, DirectoryFeedOperations.Changes, DirectoryFeedOperations.Snapshot, DockOperations.GetHosts,
        DockOperations.Status, DockOperations.AdoptTab, FamilyOperations.AdminOverview, FamilyOperations.Capabilities, FamilyOperations.Mine, HelpdeskOperations.Capabilities,
        HelpdeskOperations.LinkCheck, HelpdeskOperations.Get, HelpdeskOperations.PasswordRules, HelpdeskOperations.Search,
        HelpdeskOperations.CheckAnswers, HelpdeskOperations.CheckAuthenticator, HelpdeskOperations.CheckCode, HelpdeskOperations.Questions,
        HelpdeskOperations.SendCode, NotificationOperations.NewSignIn, ObservabilityOperations.Counters, OidcOperations.CheckAuthorize,
        OidcOperations.AuthenticateClient, OidcOperations.SignLogoutToken, OidcOperations.AuthorizeFeed, OidcOperations.SignIdToken, OidcOperations.GetKeys,
        OidcOperations.CheckSessionActivity,
        OidcUserInfoOperations.Logout, OidcUserInfoOperations.UserInfo, PasskeyOperations.Mine,
        PasskeyOperations.SignInBegin, PasskeyOperations.SignInVerify, BrokerUpdateOperations.Status,
        BrokerOperations.GetPasswordPolicy, PasswordPolicyOperations.Own, PeopleOperations.Get, PeopleOperations.Options, PeopleOperations.Photo,
        PeopleOperations.Search, BrokerOperations.Ping, ProfileOperations.GetOptions, ProfileOperations.RemovePhoto, ProfileOperations.SetPhoto,
        ProofOfWorkOperations.GetSettings, PushChannelOperations.Mine, PushChannelOperations.SendCode, QuestionsOperations.Mine,
        RecoveryOperations.Answer, RecoveryOperations.Authenticator, RecoveryOperations.Questions, RecoveryOperations.SetupConfirm,
        RecoveryOperations.SetupSkip, RecoveryOperations.SetupStatus, RecoveryOperations.Start, RecoveryOperations.Username, RecoveryOperations.Verify,
        RegistrationOperations.GetSettings, SessionOperations.SecureAccount, SettingsOperations.SearchDirectory, SettingsOperations.Get,
        PwmImportOperations.Preview, SetupOperations.SearchGroups, SetupOperations.Status, BrokerOperations.GetMyProfile,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Anything not known to be harmless counts as sensitive: a new operation is guarded until someone says otherwise.</summary>
    public static bool IsSensitive(string operation) => !NotSensitive.Contains(operation);
}
