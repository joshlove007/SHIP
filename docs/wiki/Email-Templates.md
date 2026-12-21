# Email templates

**Settings › Emails** changes the subject and text of every email SHIP sends: recovery codes, notices after a reset,
security notices, helpdesk codes and links, password expiry reminders, cleanup reports and more. SHIP keeps its own
layout and the HTML version; you only change the words.

![Emails in Settings, with the live preview](images/settings-emails.png)

## Change an email

1. Set **Settings › Notifications › Portal address** first (for example `https://ship.example.com`): links in emails,
   such as "Wasn't me" and the helpdesk's set-password links, use it.
2. **Settings › Emails**, pick the email.
3. Edit the **Subject** (one line, up to 200 characters) and the **Text** (up to 4000 characters). A blank line starts a
   new paragraph; a code (or the username in a reminder) alone in its paragraph is shown large.
4. Use placeholders in braces. Every email has `{PortalAddress}`, nearly all have `{DisplayName}` and `{Username}` (not
   the code sent while creating an account, which has no account yet, nor the cleanup report), plus their own, for example
   `{Code}` and `{ExpiresIn}` for a recovery code. The page lists the ones each email can use and marks the
   required ones (a code is never allowed in a subject).
5. Watch the **Preview**, with sample values.
6. Save, then **Send me a test**, which sends the saved wording to your own email.

**Reset to default** goes back to SHIP's own wording. Emails you never change keep SHIP's wording automatically, including
improvements in later versions.

## Rules SHIP enforces

- Unknown placeholders, stray braces and a missing required placeholder are refused when you save.
- Values are HTML-encoded in the HTML version, and a value that looks like a placeholder stays text, so nothing a user
  typed can inject markup or another placeholder.
- `{SecureLink}` is the "Wasn't me" link: alone in its paragraph it becomes a *Wasn't you? Secure your account* button.
  Remove it to send that email without one.
- If the section can't be read, every email goes out in SHIP's own wording (event 6312), so codes keep working.

The full list of emails and their placeholders is in [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#mailtemplates-the-wording-of-ships-emails).
