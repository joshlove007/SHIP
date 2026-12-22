# Migrating from PWM

SHIP was built to replace PWM, so most of what you set up there comes along: settings through an import, and your
users' security answers and authenticators by reading PWM's own attributes.

## What carries over

| From PWM | In SHIP |
|---|---|
| Security questions, how many to set up and ask, answer lengths, case | **Security questions** settings |
| Users' answers (`pwmResponseSet`, PBKDF2 and the salted SHA formats) | Read and checked exactly like PWM; users don't set them up again |
| Forgotten password: on or off, the OUs, the methods (email token, questions, OTP) | **Forgotten passwords** |
| New user registration: on or off, the OU, email verification | **Self-registration** |
| Update profile: recovery email, mobile phone, photo, email verification | **Profile editing** |
| OTP: on or off, recovery codes, and authenticators in `pwmOtpSecret` when PWM stored them unencrypted in LDAP | **Authenticator app** |
| SMTP server, port, security, username, sender | **Mail** (the password is never imported: enter it again) |
| Site title, a background color, an embedded logo | **General**: site name, accent color, logo |
| Site URL | **Notifications › Portal address** |

What doesn't carry over, and why, is listed in the preview itself: PWM's own password rules (SHIP uses the domain's
policy plus its own Password rules), session timeouts, code lengths, extra form fields, other languages, extra PWM
profiles (only the first of each kind is read), and authenticators PWM kept in its database or encrypted with its own key
(those users set them up again).

## 1. Import the settings

1. Copy `PwmConfiguration.xml` from PWM's application folder (in Docker, the folder mounted at `/config`).
2. In SHIP, **Settings › Import from PWM** (or step 3 of the setup wizard), and **Choose PwmConfiguration.xml**. Reading
   it changes nothing.
3. SHIP shows every setting it would change, with the value SHIP has now and where in PWM it came from. Anything that
   would make SHIP less careful than PWM was, guesses, and values SHIP already has aren't picked to start with.

   ![The import preview](images/wizard-import-preview.png)

4. Untick anything you don't want, then **Import N settings** and confirm. Each section is saved like a change in
   Settings (event 8001 for each).

   ![Confirming the import](images/wizard-import-confirm.png)

5. Enter the SMTP password under **Settings › Mail** and use **Send test email**.

To see the same preview on the DC without the portal (nothing is saved):

```powershell
& "$env:ProgramFiles\SHIP Broker\ship-broker.exe" import-pwm C:\path\to\PwmConfiguration.xml --dry-run
```

## 2. Keep the addresses people know

If people know PWM at `passwordreset.example.com`, give SHIP that name too and redirect it:

```yaml
    environment:
      - Ship__Hosting__PublicUrl=https://ship.example.com
      - Ship__Hosting__HostRedirects__passwordreset.example.com=/
```

Point the old name at SHIP in your reverse proxy. [deployment.md](https://github.com/joshlove007/SHIP/blob/main/docs/deployment.md#extra-host-names) has the details.

## 3. Switch over

1. Try SHIP with a few accounts: sign in, **Forgot password** with each method, and a helpdesk reset if you used PWM's
   helpdesk ([Helpdesk and delegation](Helpdesk-and-Delegation.md)).
2. Move the old address over, then stop PWM.
3. Once users save new answers in SHIP (My profile suggests it after they use old ones), PWM can no longer check those
   answers: SHIP writes its own stronger format. Don't run both for recovery.

## 4. Tidy up afterwards

- **Make `pwmResponseSet` confidential.** By default every authenticated user can read it. With Schema Admins rights:

  ```powershell
  $schema = (Get-ADRootDSE).schemaNamingContext
  Set-ADObject "CN=pwmResponseSet,$schema" -Replace @{ searchFlags = 129 }
  ```

- Remove PWM's proxy account, or at least its rights, once PWM is gone. SHIP's broker doesn't need it.
- If you keep authenticators in `pwmOtpSecret`, consider making it confidential the same way, and check users can't
  write it themselves: SHIP refuses authenticator sign-ins for anyone who can.

Every PWM setting SHIP reads, and how: [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#importing-settings-from-pwm).
