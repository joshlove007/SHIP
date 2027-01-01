namespace Ship.Broker.Core.Notifications;

/// <summary>A change to an account its owner is told about (<see cref="NotificationsPolicy"/> says which ones).</summary>
public enum SecurityEvent
{
    /// <summary>The owner changed the password with the current one.</summary>
    PasswordChanged,

    /// <summary>The recovery email was changed or removed in My profile.</summary>
    RecoveryEmailChanged,

    /// <summary>The mobile phone number was changed or removed in My profile.</summary>
    MobileChanged,

    /// <summary>An authenticator app was set up (in My profile, or while signing in).</summary>
    AuthenticatorAdded,

    /// <summary>The owner removed their authenticator app.</summary>
    AuthenticatorRemoved,

    /// <summary>An admin or the helpdesk reset the authenticator app.</summary>
    AuthenticatorReset,

    /// <summary>New recovery codes replaced the old ones.</summary>
    RecoveryCodesReplaced,

    /// <summary>The owner saved security questions.</summary>
    SecurityQuestionsSaved,

    /// <summary>An admin or the helpdesk cleared the security questions.</summary>
    SecurityQuestionsCleared,

    /// <summary>An admin or the helpdesk unlocked the account.</summary>
    AccountUnlocked,

    /// <summary>A sign-in from a browser the portal hasn't seen this account in.</summary>
    NewSignIn,

    /// <summary>The helpdesk reset the password (generated or typed).</summary>
    PasswordReset,

    /// <summary>The owner set a password with a set-password link the helpdesk sent.</summary>
    PasswordSetWithLink,

    /// <summary>The owner confirmed or removed a push channel (ntfy, Gotify, Pushover, Telegram, Signal) in My profile.</summary>
    PushChannelChanged,

    /// <summary>The directory locked the account after too many wrong passwords.</summary>
    AccountLocked,

    /// <summary>The owner added a passkey in My profile.</summary>
    PasskeyAdded,

    /// <summary>The owner removed a passkey.</summary>
    PasskeyRemoved,

    /// <summary>An admin or the helpdesk removed all of the account's passkeys.</summary>
    PasskeysReset,
}
