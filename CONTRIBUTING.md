# Contributing to SHIP

Thanks for helping. SHIP manages passwords and directory accounts, so the bar for changes is careful rather than fast:
every change is built, tested and reviewed before it reaches `main`.

- **Found a security problem?** Don't open an issue or a pull request; follow [SECURITY.md](SECURITY.md).
- **Found a bug or have an idea?** Open an [issue](https://github.com/joshlove007/SHIP/issues/new/choose) first for
  anything bigger than a small fix, so we can agree on the approach.

## Build and test

You need the .NET SDK pinned in [global.json](global.json) (.NET 11). Docker is only needed to build the image.

```bash
dotnet build Ship.slnx                        # warnings are errors: it must build with 0 warnings
dotnet test --solution Ship.slnx --no-build   # the whole suite (xUnit v3 on Microsoft Testing Platform)
docker build -f docker/Dockerfile -t ship:dev .
```

Tests must pass on a busy machine: move the fake clock instead of sleeping, and wait for conditions with generous bounds.

### Click through it locally

The dev harness serves the whole portal against a fake directory and a fake broker, on 127.0.0.1 only, with made-up
users, groups, computers and settings:

```bash
dotnet test --project tests/Ship.Tests -- --filter-method "*Serve_the_portal_for_manual_testing" --xunit-info --explicit only
```

Open `http://127.0.0.1:5400` (or set `SHIP_DEV_PORT`) and sign in as `jordan.langley` (an admin) or `jane.doe` with the
password in `FakeDirectory.Password`. Admins set up an authenticator app on their first sign-in; any authenticator app,
or `oathtool --totp -b KEY`, works with the key the page shows. One-time codes and emails are written to
`%TEMP%\ship-dev-mail.txt`. The comments on `DevHarness` in [tests/Ship.Tests/DevHarness.cs](tests/Ship.Tests/DevHarness.cs)
list everything the fake directory has to try, and other methods there serve the setup wizard and direct LDAP mode.
Stop it with Ctrl+C when you're done (it locks the test assemblies while it runs).

[docs/development.md](docs/development.md) has the project layout, the shared seams, the Settings contract, the UI rules
and the rules every change follows. Read it before your first change.

## Rules that matter most

1. **The broker decides.** Anything that changes the directory is a broker operation that checks proof itself. Never
   trust a username, SID or role the portal sends.
2. **Act as the user when you can** (S4U), and fall back to the broker's own rights only behind an explicit allow-list.
3. **Fail closed.** Missing, unreadable or ambiguous data is refused, never treated as permissive.
4. **No secrets** in code, configuration, logs, exceptions or test data.
5. **Same answer, same time** for anonymous failures that could reveal whether an account exists.
6. **Tests** for the behavior you add, with `TestBroker` and `FakeDirectory` for broker logic and `PortalWithBroker` for
   pages. Describe in the pull request what needs a live test on a real domain controller.

## Pull requests

- `main` only changes through pull requests, one feature or fix per branch.
- Every pull request needs the **Build**, **Docker image** and **Owner approval** checks to pass and one approving review.
  For the owner's and Dependabot's pull requests, Copilot's approval is enough; everyone else's also need the owner's
  approval on the latest commit. Changes under `.github/` (workflows, Dependabot, CODEOWNERS) also need a code owner's
  review, because workflow files decide which checks pass. Copilot's approval doesn't count for that, so Dependabot's
  Actions updates need the owner's approval and the owner's own `.github/` changes merge through the admin bypass.
- Copilot reviews every push. Address each comment (fix it, or reply with the reason it doesn't apply) and resolve the
  thread.
- Review your own diff before you push: build, run the tests, and read it as a reviewer would. Fill in the pull request
  template, including the security checklist.
- Update the docs your change touches: `docs/broker.md` for policy settings and event IDs, the wiki pages in
  `docs/wiki/` for anything a guide describes, and `TODO.md`.

## Commit messages

Look at `git log` for the style. In short:

- A short, plain summary in the imperative and sentence case, with no prefix: *Add CSV and LDIF export and CSV import to
  the admin console (A35)*, *Fix pins, palette actions, install button and service worker edge cases*.
- A blank line, then a body that says what changed and why when the summary isn't enough.
- Write the way a person would: plain language and no em dashes.
- Commits made with an AI assistant end with a `Co-authored-by:` trailer naming it.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE), like the rest
of SHIP.
