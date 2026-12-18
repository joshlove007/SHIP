# Developing SHIP

This guide is for anyone (people or coding agents) adding a feature. Read [architecture.md](architecture.md) first; the
security model there is not optional.

## Layout

| Project | What goes there |
|---|---|
| `src/Ship.Channel` | Wire contracts shared by portal and broker. One file per feature in `Contracts/`, for example `Contracts/Registration.cs`, holding an operations class (`public static class RegistrationOperations { public const string Register = "registration.create"; }`), then the feature's error codes class (`RegistrationErrorCodes`), then the request and response records |
| `src/Ship.Core` | Shared logic with no I/O: naming, password rules, form validation |
| `src/Ship.Broker.Core` | The broker's decisions, one folder per feature (see below). Cross-platform so CI can test it |
| `src/Ship.Broker` | Windows-only. `ActiveDirectory` is a partial class: `ActiveDirectory.cs` holds what every feature shares, and each feature has `ActiveDirectory.<Feature>.cs` implementing its directory interface. `BrokerServices` registers it for every interface |
| `src/Ship.Portal` | The website. Feature pages in `Components/Pages`, feature-specific broker calls in a small client class that wraps `BrokerClient.CallAsync` |
| `tests/Ship.Tests` | Tests. Broker tests live in `Broker/`, one `<Feature>Tests` class per feature folder; `PortalWithBroker` runs the real portal against the real broker logic |

### Inside `Ship.Broker.Core`

Namespaces follow folders. One type per file, named after the type.

```
Ship.Broker.Core/
  BrokerCoreServiceCollectionExtensions.cs   AddShipBrokerCore: shared services, then one Add<Feature> line per feature
  BrokerPolicy.cs                            AddBrokerPolicy<T>: binds a policy.json section the same way for every feature
  IAccountDirectory.cs, DirectoryAccount.cs  the directory every feature uses, plus its outcomes
  IBrokerMailer.cs, BrokerMail.cs            mail, for features that send it
  AccountPolicy.cs                           accounts that never use SHIP (built-in, disabled, computers)
  Operations/      IBrokerOperation, the router, BrokerRequests helpers, BrokerOperationOptions, PingOperation
  Sessions/        session tickets, SessionResolver (session ticket to account)
  OneTimeCodes/    codes the broker mails to prove someone reads a mailbox
  DirectoryText/   LDAP filter and DN escaping, login names, photo data URLs
  Passwords/       sign-in with a password, password changes, CredentialGate, SignInThrottle
  Registration/    self-registration
  Recovery/        forgotten passwords
  Profile/         reading and editing your own profile and photo
  Admin/           the directory admin console
```

A feature folder holds everything that belongs to the feature and nothing else:

- `I<Feature>Directory`: the directory calls only this feature needs, with their `<Action>Outcome` enums. Don't grow
  `IAccountDirectory`.
- `<Feature>Policy`: its `policy.json` section (see below).
- Shared services for the feature's operations, if any (`CredentialGate`, `RecoveryCoordinator`, `ProfileWriter`,
  `AdminGate`), and one `<Name>Operation` class per operation.
- `<Feature>Services`: one `internal static Add<Feature>(this IServiceCollection services, IConfiguration policy)` that
  binds the policy, then registers services, then operations. Add one line for it in `AddShipBrokerCore`.

## Shared seams

- **Broker policy:** settings an admin controls on the DC (registration OU, admin group, editable attributes) go in
  `C:\ProgramData\SHIP Broker\policy.json`. Each feature has one section and one policy class: a `SectionName` constant, a
  `policy.json` example in its summary, defaults set as property initializers and stated as "Default: ..." in each
  property's summary, and lists typed `IReadOnlyList<string>`. Bind it with `services.AddBrokerPolicy<T>(policy, T.SectionName)`
  so a configured list replaces the default. Document every setting in the feature's table in [broker.md](broker.md).
  Tests pass policy values as a dictionary, like `["Registration:Enabled"] = "true"`.
- **Mail:** broker operations that send mail use `IBrokerMailer` and must cope with `IsConfigured == false` by telling the
  user the feature isn't available. Tests register a `FakeMailer` through `TestBroker.Create(..., services: ...)`.
- **Errors:** generic failures use `BrokerErrorCodes` (`InvalidRequest`, `InvalidSession`, `Denied`, ...). Anything
  specific to a feature goes in its `<Feature>ErrorCodes` class in Ship.Channel. Wire strings never change once released.

## Active Directory code

Every feature file in `src/Ship.Broker` works the same way:

- Each call is `Task.Run(() => AsUser(account, connection => ...))` or `Task.Run(() => AsBroker(connection => ...))`, so
  the identity is visible at a glance. Use `AsUser` (S4U as the signed-in user) whenever the user could do it themselves,
  and `AsBroker` only for what they can't, as `ActiveDirectory.cs` explains.
- Map the LDAP result codes you expect to the feature's outcome enum and let anything unexpected throw: the channel logs it
  (event 2006) and the portal shows a generic error.
- Use the shared helpers in `ActiveDirectory.cs` (`FindUserByLogin`, `FindUserBySid`, `PasswordState`, `UnicodePwd`,
  `Replace`, `Text`, `FileTime`) rather than writing your own, and clear password bytes when you're done with them.
- Keep it thin. No decisions here: what may be done, to whom, is decided in Ship.Broker.Core where it can be tested.

## Logging

Use source-generated `[LoggerMessage]` methods, declared `private static partial void Log<What>(ILogger logger, ...)` in the
class that logs, with the exception (if any) as the second parameter. Event IDs are fixed per feature range and listed
in the table in [broker.md](broker.md#7-event-ids); add new ones there. Phrase refusals as "<what> refused for {Account}: {Reason}." (naming the account
whenever there is one) and Active Directory refusals as "Active Directory refused <what> for {Account}: {Result} ({Reason}).".
Never log passwords, codes, tokens or attribute values.

| Range | Feature |
|---|---|
| 1000s | Sign-in and passwords |
| 2000s | Channel |
| 3000s | Service |
| 4000s | Self-registration |
| 5000s | Profile editing |
| 6000s | Forgotten passwords |
| 7000s | Directory admin console |

## Tests

Broker tests follow one pattern (see `TestBroker`): a `FakeDirectory`, a clock from `TestBroker.Clock()`, the feature's
policy as a `_policy` dictionary that tests adjust before their first request, a broker created on first use, and the
shared `SendAsync` and `SignInAsync` helpers. `FakeDirectory` is partial: add `FakeDirectory.<Feature>.cs` implementing the
feature's directory interface, and `TestBroker` serves it automatically. Pass `logs:` to check the audit trail.

## Rules every change follows

1. **The broker decides.** Anything that changes the directory, or reads something the user couldn't read themselves, is a
   broker operation that checks proof itself: a session ticket (`SessionResolver`), a password (`CredentialGate`), or a
   one-time code the broker issued. Never trust a username, SID or role the portal sends.
2. **Act as the user when you can.** Reads and writes on behalf of a signed-in user run as that user (`AsUser`, S4U
   impersonation), so AD's own permissions apply. Only fall back to the broker's own rights (`AsBroker`) for things users
   can't do themselves (self-registration, forgotten password), and then restrict it with an explicit allow-list.
3. **Never reachable from anonymous flows:** built-in accounts (`AccountPolicy`), accounts with `adminCount=1`, and anything
   outside the OUs the admin configured.
4. **No secrets in the container,** in configuration, logs, exceptions or test data. Records carrying passwords or codes
   override `ToString()`. Log usernames and outcomes, never secret values.
5. **Same answer, same time** for failures that would otherwise reveal whether an account exists (`CredentialGate.FailAsync`).
6. **Event log IDs** come from the feature's range above, and each one is listed in broker.md.
7. **Tests:** cover the decision logic in `Ship.Broker.Core` with `TestBroker`, and the portal flow with `PortalWithBroker`.
   Add cases that would fail without the change; don't test framework behavior. The Windows `ActiveDirectory` code can't run
   in CI; keep it thin and describe what needs a live test in the pull request.
8. **Build cleanly:** `dotnet build Ship.slnx` with zero warnings (warnings are errors) and `dotnet test --solution Ship.slnx`.

## Pull requests

- One feature per branch and pull request, against `main`.
- Copilot reviews every push. Address each comment (fix it, or reply with the reason it doesn't apply) and resolve the
  thread. The `Build`, `Docker image` and `Owner approval` checks must pass.
- Write titles, descriptions, commit messages and replies the way a person would: plain language, no em dashes, and no
  "[Copilot]" prefixes.