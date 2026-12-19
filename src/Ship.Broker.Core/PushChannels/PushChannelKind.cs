using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.PushChannels;

/// <summary>A service SHIP can send codes and notices through besides email.</summary>
public enum PushChannelKind
{
    /// <summary>ntfy (ntfy.sh or self-hosted): the user subscribes to a topic.</summary>
    [Display(Name = "ntfy")]
    Ntfy,

    /// <summary>Gotify (self-hosted): the user creates an app on the admin's Gotify server and gives its token.</summary>
    [Display(Name = "Gotify")]
    Gotify,

    /// <summary>Pushover: the user gives their user key; the app token is the admin's.</summary>
    [Display(Name = "Pushover")]
    Pushover,

    /// <summary>Telegram: the user starts a chat with the admin's bot and gives the chat id.</summary>
    [Display(Name = "Telegram")]
    Telegram,

    /// <summary>Signal, through the admin's signal-cli-rest-api: the user gives their phone number.</summary>
    [Display(Name = "Signal")]
    Signal,
}

/// <summary>Where users' confirmed push destinations are kept (<see cref="PushChannelsPolicy.Storage"/>).</summary>
public enum PushDestinationStorage
{
    /// <summary>
    /// Encrypted files, one per user: on the domain controller the broker runs on, readable only by SYSTEM and Administrators,
    /// or in direct LDAP mode in the portal's key folder, readable only by the app.
    /// </summary>
    [Display(Name = "Encrypted files kept by SHIP")]
    BrokerFiles,

    /// <summary>An attribute on the user (<see cref="PushChannelsPolicy.Attribute"/>), encrypted by the broker and tied to the account.</summary>
    [Display(Name = "An attribute on the user")]
    DirectoryAttribute,
}
