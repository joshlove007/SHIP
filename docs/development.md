# Developing SHIP

This guide is for anyone (people or coding agents) adding a feature. Read [architecture.md](architecture.md) first; the
security model there is not optional.

## Layout

| Project | What goes there |
|---|---|
| `src/Ship.Channel` | Wire contracts shared by portal and broker. One file per feature in `Contracts/`, for example `Contracts/Registration.cs`, holding the request/response records, an operations class (`public static class RegistrationOperations { public const string Register = "registration.create"; }`) and any new error codes |
| `src/Ship.Core` | Shared logic with no I/O: naming, password rules, form validation |
| `src/Ship.Broker.Core` | The broker's decisions. One `IBrokerOperation` class per operation in `Operations/`, registered with one line in `BrokerCoreServiceCollectionExtensions.AddShipBrokerCore`. Cross-platform so CI can test it |
| `src/Ship.Broker` | Windows-only: `ActiveDirectory` is a partial class, one file per feature (`ActiveDirectory.Registration.cs`). Features that need new directory calls define their own interface in `Ship.Broker.Core` (for example `IRegistrationDirectory`) rather than growing `IAccountDirectory` |
| `src/Ship.Portal` | The website. Feature pages in `Components/Pages`, feature-specific broker calls in a small client class that wraps `BrokerClient.CallAsync` |
| `tests/Ship.Tests` | Tests. `TestBroker.Create` gives the real broker logic over a fake directory; `FakeDirectory` is partial, add `FakeDirectory.<Feature>.cs`; `PortalWithBroker` runs the real portal against it |

## Shared seams

- **Broker policy:** settings an admin controls on the DC (registration OU, admin group, editable attributes) go in
  `C:\ProgramData\SHIP Broker\policy.json`. Each feature has its own section and options class, bound in `AddShipBrokerCore`.
  Tests pass policy values to `TestBroker.Create(..., policy: ...)`.
- **Mail:** broker operations that send mail use `IBrokerMailer` and must cope with `IsConfigured == false` by telling the
  user the feature isn't available. Tests register a fake mailer through `TestBroker.Create(..., services: ...)`.

## Rules every change follows

1. **The broker decides.** Anything that changes the directory, or reads something the user couldn't read themselves, is a
   broker operation that checks proof itself: a session ticket (`SessionResolver`), a password (`CredentialGate`), or a
   one-time code the broker issued. Never trust a username, SID or role the portal sends.
2. **Act as the user when you can.** Reads and writes on behalf of a signed-in user run as that user (S4U impersonation,
   see `ActiveDirectory.Profile.cs`), so AD's own permissions apply. Only fall back to the broker's own rights for things
   users can't do themselves (self-registration, forgotten password), and then restrict it with an explicit allow-list.
3. **Never reachable from anonymous flows:** built-in accounts (`AccountPolicy`), accounts with `adminCount=1`, and anything
   outside the OUs the admin configured.
4. **No secrets in the container,** in configuration, logs, exceptions or test data. Records carrying passwords or codes
   override `ToString()`. Log usernames and outcomes, never secret values.
5. **Same answer, same time** for failures that would otherwise reveal whether an account exists (`CredentialGate.FailAsync`).
6. **Event log IDs** for broker log messages are fixed per feature range: 1000s sign-in and passwords, 2000s channel,
   3000s service, 4000s registration, 5000s profile editing, 6000s forgotten password, 7000s admin console.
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
