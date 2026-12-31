using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Alerts;

/// <summary>The <c>AdminAlerts</c> section: what the admins are told about, and how.</summary>
[SettingsSection("Admin alerts", Description = "Tell the admins about changes to privileged groups and other trouble, by email, their push channel and a signed webhook.", Order = 96)]
public sealed class AdminAlertsPolicy : IValidatableObject
{
    public const string SectionName = "AdminAlerts";

    [Display(Name = "Privileged group changes", Description = "Members added to or removed from privileged groups (Domain, Enterprise and Schema Admins, Administrators, the operator groups and others) or SHIP's admin group, however the change was made. Compared every minute, so a change undone within that minute isn't seen.", GroupName = "Alert about", Order = 1)]
    public bool GroupChanges { get; set; } = true;

    [Display(Name = "Broker offline", Description = "The portal lost the broker for more than five minutes. Sent by the portal to the webhook below.", GroupName = "Alert about", Order = 2)]
    public bool BrokerOffline { get; set; } = true;

    [Display(Name = "Lockout storms", Description = "Many accounts locked out within 15 minutes: brute force or a noisy password spray.", GroupName = "Alert about", Order = 3)]
    public bool LockoutStorms { get; set; }

    [Display(Name = "Accounts locked for a storm", GroupName = "Alert about", Order = 4)]
    [Range(2, 500)]
    public int LockoutStormAccounts { get; set; } = 5;

    [Display(Name = "Recovery abuse", Description = "Many refused password recovery attempts within an hour.", GroupName = "Alert about", Order = 5)]
    public bool RecoveryAbuse { get; set; }

    [Display(Name = "Refused attempts for abuse", GroupName = "Alert about", Order = 6)]
    [Range(5, 10_000)]
    public int RecoveryAbuseAttempts { get; set; } = 30;

    [Display(Name = "Email the admins", Description = "Members of SHIP's admin group, at their mail address (or recovery email).", GroupName = "Send by", Order = 10)]
    public bool Email { get; set; } = true;

    [Display(Name = "Push to the admins", Description = "Members of SHIP's admin group who set up a push channel.", GroupName = "Send by", Order = 11)]
    public bool Push { get; set; } = true;

    [Display(Name = "Webhook address", Description = "Gets a JSON POST signed with the secret below. Must be https, or http on a private network.", GroupName = "Webhook", Order = 20)]
    [MaxLength(PushServerAddress.MaxLength)]
    public string? WebhookUrl { get; set; }

    [Display(Name = "Webhook secret", Description = "Signs each request (X-Ship-Signature). The webhook is only used once this is set.", GroupName = "Webhook", Order = 21)]
    [SettingEditor(SettingEditor.Secret)]
    public string? WebhookSecret { get; }

    [Display(Name = "Webhook is on a private network", GroupName = "Webhook", Order = 22)]
    public bool AllowPrivateNetwork { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!string.IsNullOrWhiteSpace(WebhookUrl) && PushServerAddress.Parse(WebhookUrl) is null)
        {
            yield return new ValidationResult("Enter an address such as https://hooks.example.com/ship, without a user name, query or #.", [nameof(WebhookUrl)]);
        }
    }
}
