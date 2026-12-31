using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.PasswordPolicies;

namespace Ship.Tests.Broker;

// Fine-grained password policies: the Password Settings Container and a user's own resultant policy. PSOs themselves are
// objects of the admin object tree (FakeDirectory.AdminObjects.cs), read and changed through it.
internal sealed partial class FakeDirectory : IPasswordPolicyDirectory
{
    public static readonly Guid PasswordSettingsContainerId = ObjectId(951);

    public const string PasswordSettingsContainerDn = "CN=Password Settings Container,CN=System," + DomainDn;

    /// <summary>False acts like a delegated admin who can't read the Password Settings Container (only Domain Admins can by default).</summary>
    public bool PasswordSettingsReadable { get; set; } = true;

    /// <summary>When set, reading someone's own resultant policy throws this, like a directory error.</summary>
    public Exception? ResultantPolicyFailure { get; set; }

    /// <summary>The accounts whose own resultant policy was read with the broker's rights.</summary>
    public List<string> ResultantPolicyReads { get; } = [];

    /// <summary>Runs once before the next read of the Password Settings Container (someone else changing a policy meanwhile).</summary>
    public Action? BeforeContainerRead { get; set; }

    public Task<AdminEntry?> ReadContainerAsync(DirectoryAccount admin, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken)
    {
        AdminCalls.Add($"read password settings container by {admin.SamAccountName}");
        if (BeforeContainerRead is { } meanwhile)
        {
            BeforeContainerRead = null;
            meanwhile();
        }
        var container = _objects.FirstOrDefault(item => string.Equals(item.DistinguishedName, PasswordSettingsContainerDn, StringComparison.OrdinalIgnoreCase));
        return Task.FromResult(PasswordSettingsReadable && container is not null ? ToEntry(container, attributes, int.MaxValue) : null);
    }

    /// <summary>The domain's lockoutDuration as Active Directory stores it (negative 100 ns); 2 hours by default. Null leaves it out.</summary>
    public string? DomainLockoutDuration { get; set; } = "-72000000000";

    public Task<AdminEntry?> ReadDomainPolicyAsync(IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        Task.FromResult<AdminEntry?>(DomainLockoutDuration is { } value
            ? new AdminEntry(DomainDn, [new KeyValuePair<string, AdminEntryValues>("lockoutDuration", new AdminEntryValues([System.Text.Encoding.UTF8.GetBytes(value)]))])
            : null);

    public Task<ResultantPolicyRead> ReadResultantPolicyAsync(DirectoryAccount account, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken)
    {
        ResultantPolicyReads.Add(account.SamAccountName);
        if (ResultantPolicyFailure is { } failure)
        {
            throw failure;
        }

        var user = _objects.FirstOrDefault(item => string.Equals(item.Text("objectSid"), account.Sid, StringComparison.OrdinalIgnoreCase));
        if (user?.Text(PasswordSettingsText.Resultant) is not { } dn)
        {
            return Task.FromResult(ResultantPolicyRead.None);
        }

        var policy = _objects.FirstOrDefault(item => string.Equals(item.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase));
        return Task.FromResult(new ResultantPolicyRead(true, policy is null ? null : ToEntry(policy, attributes, int.MaxValue)));
    }

    /// <summary>Adds a PSO to the container with the given settings (as Active Directory stores them).</summary>
    public FakeObject AddPasswordSettings(int number, string name, int precedence, params (string Name, string Value)[] values)
    {
        var pso = Make(ObjectId(number), $"CN={name},{PasswordSettingsContainerDn}", ["top", PasswordSettingsText.ObjectClass], [.. PsoDefaults(precedence), .. values]);
        foreach (var (attribute, value) in values)
        {
            pso.Values[attribute] = [value];
        }

        _objects.Add(pso);
        return pso;
    }

    private static (string, string)[] PsoDefaults(int precedence) =>
    [
        (PasswordSettingsText.Precedence, precedence.ToString(System.Globalization.CultureInfo.InvariantCulture)),
        (PasswordSettingsText.MinimumLength, "12"), (PasswordSettingsText.Complexity, "TRUE"), (PasswordSettingsText.ReversibleEncryption, "FALSE"),
        (PasswordSettingsText.HistoryLength, "24"), (PasswordSettingsText.MinimumAge, "-864000000000"), (PasswordSettingsText.MaximumAge, "-36288000000000"),
        (PasswordSettingsText.LockoutThreshold, "5"), (PasswordSettingsText.LockoutDuration, "-18000000000"), (PasswordSettingsText.LockoutObservationWindow, "-18000000000"),
        ("showInAdvancedViewOnly", "TRUE"),
    ];
}
