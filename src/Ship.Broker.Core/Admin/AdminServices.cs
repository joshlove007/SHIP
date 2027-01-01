using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Admin;

internal static class AdminServices
{
    /// <summary>The directory admin console. The host registers an <see cref="IAdminDirectory"/>, <see cref="IAdminObjectDirectory"/> and <see cref="IAdminSecretsDirectory"/>.</summary>
    public static IServiceCollection AddAdmin(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<AdminPolicy>(policy, AdminPolicy.SectionName);
        services.AddSingleton<AdminGate>();
        services.AddSingleton<AdminSelfChanges>();
        services.AddSingleton<AdminGroupRoutes>();
        services.AddSingleton<AdminActions>();
        services.AddSingleton<AdminConsoleAccess>();
        services.AddSingleton<MustChangeMembers>();
        services.AddSingleton<IBrokerOperation, AdminCapabilitiesOperation>();
        services.AddSingleton<IBrokerOperation, AdminSearchUsersOperation>();
        services.AddSingleton<IBrokerOperation, AdminGetUserOperation>();
        services.AddSingleton<IBrokerOperation, AdminResetPasswordOperation>();
        services.AddSingleton<IBrokerOperation, AdminUnlockOperation>();
        services.AddSingleton<IBrokerOperation, AdminSetEnabledOperation>();
        services.AddSingleton<IBrokerOperation, AdminSetPersonKindOperation>();

        // Offboard and Lock down call these operations themselves.
        services.AddSingleton<AdminSetEnabledOperation>();
        services.AddSingleton<AdminResetPasswordOperation>();
        services.AddSingleton<AdminResetAuthenticatorOperation>();
        services.AddSingleton<Passkeys.AdminRemovePasskeysOperation>();
        services.AddSingleton<AdminClearQuestionsOperation>();
        services.AddSingleton<AdminMembershipChangeOperation>();
        services.AddSingleton<AdminLifecycle.AdminMoveOperation>();
        // The hosts register a file first; without one the record lasts as long as the broker.
        services.TryAddSingleton(new OffboardStore(new InMemoryReminderStateStore()));
        services.AddSingleton<AdminOffboard>();
        services.AddSingleton<IBrokerOperation, AdminOffboardPreviewOperation>();
        services.AddSingleton<IBrokerOperation, AdminOffboardApplyOperation>();
        services.AddSingleton<IBrokerOperation, AdminOffboardRestoreOperation>();
        services.AddSingleton<IBrokerOperation, AdminClearQuestionsOperation>();
        services.AddSingleton<AdminReadRules>();
        services.AddSingleton<AdminObjects>();
        services.AddSingleton<AdminObjectActions>();
        services.AddSingleton<AdminSchemaCache>();
        services.AddSingleton<AdminAttributeSheets>();
        services.AddSingleton<IBrokerOperation, AdminChildrenOperation>();
        services.AddSingleton<IBrokerOperation, AdminObjectSearchOperation>();
        services.AddSingleton<IBrokerOperation, AdminGetObjectOperation>();
        services.AddSingleton<IBrokerOperation, AdminGroupLeadsToAdminsOperation>();
        services.AddSingleton<IBrokerOperation, AdminGroupMembersOperation>();
        services.AddSingleton<IBrokerOperation, AdminMembershipChangeOperation>();
        services.AddSingleton<IBrokerOperation, AdminComputerSetEnabledOperation>();
        services.AddSingleton<IBrokerOperation, AdminAttributesOperation>();
        services.AddSingleton<IBrokerOperation, AdminAttributeChangeOperation>();
        services.AddSingleton<IBrokerOperation, AdminResetAuthenticatorOperation>();
        services.AddSingleton<IBrokerOperation>(provider => provider.GetRequiredService<Passkeys.AdminRemovePasskeysOperation>());
        services.AddSingleton<IBrokerOperation, AdminSignOutSessionsOperation>();
        services.AddSingleton<AdminSecretGate>();
        services.AddSingleton<AdminLapsExpiry>();
        services.AddSingleton<Queries.ILapsPasswordExpiry>(provider => provider.GetRequiredService<AdminLapsExpiry>());
        services.AddSingleton<IBrokerOperation, AdminLapsOperation>();
        services.AddSingleton<IBrokerOperation, AdminLapsRevealOperation>();
        services.AddSingleton<IBrokerOperation, AdminLapsExpireOperation>();
        services.AddSingleton<IBrokerOperation, AdminBitLockerKeysOperation>();
        services.AddSingleton<IBrokerOperation, AdminBitLockerRevealOperation>();
        services.AddSingleton<IBrokerOperation, AdminBitLockerFindOperation>();
        services.AddSingleton<AdminAccountTabs>();
        services.AddSingleton<AdminOrganizationTabs>();
        services.AddSingleton<AdminResetNotice>();
        services.AddSingleton<IBrokerOperation, AdminAccountGetOperation>();
        services.AddSingleton<IBrokerOperation, AdminAccountChangeOperation>();
        services.AddSingleton<IBrokerOperation, AdminOrganizationGetOperation>();
        services.AddSingleton<IBrokerOperation, AdminOrganizationChangeOperation>();
        services.AddSingleton<IBrokerOperation, AdminPasswordRulesOperation>();
        services.AddSingleton<ISettingsCheck, AdminGroupCheck>();
        services.AddSingleton<ISettingsCheck, AdminNetworkCheck>();
        return services;
    }
}
