namespace Ship.Broker.Core;

/// <summary>
/// The <c>AppAccounts</c> section: the objectGUIDs of the OU and group "Connect an app" made. The broker writes it; there's
/// no Settings page for it. See <see cref="AppAccountRecords"/>.
/// </summary>
public sealed class AppAccountsPolicy
{
    public const string SectionName = "AppAccounts";

    public string? Ou { get; set; }

    public string? Group { get; set; }
}
