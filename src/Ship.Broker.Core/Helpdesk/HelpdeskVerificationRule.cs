namespace Ship.Broker.Core.Helpdesk;

/// <summary>How the helpdesk must check a caller before an action.</summary>
public enum HelpdeskVerificationRule
{
    /// <summary>Any check the policy turns on: a code by email, the authenticator app, or the security questions.</summary>
    AnyMethod,

    /// <summary>A code by email or from the authenticator app; security answers alone aren't enough.</summary>
    CodeOrAuthenticator,

    /// <summary>No check. Only sensible for low-risk actions where AD's own delegation is the real limit.</summary>
    NotNeeded,
}
