using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Mail;

/// <summary>The write-only Mail password in Settings, kept by the host's <see cref="IMailPasswordStore"/> and bound to the server it's for.</summary>
public sealed class MailPasswordSetting(MailCredentials credentials) : ISettingSecret
{
    public string Section => MailPolicy.SectionName;

    public string Setting => nameof(MailPolicy.Password);

    public bool IsSet => credentials.IsSet;

    public void Save(string value, object policy) => credentials.Save(value, (MailPolicy)policy);

    public void Clear() => credentials.Clear();
}
