# Show SHIP inside HomePort

SHIP can be a tab in a home portal. With **HomePort** (or any portal that speaks the [Dock protocol](https://github.com/joshlove007/OwnWaters-Dock))
it feels like one app: one top bar (the portal's), SHIP's sections in it, one Ctrl+K search, the portal's light or dark
mode and accent color, deep links that survive a refresh, and a badge on the tab when a password expires soon. Other portals (Organizr,
Homepage) can show SHIP in a frame too, with SHIP's own slim row of sections.

It's off until you pair a portal.

## Before you start

- **Same parent domain.** Put both under one domain, for example `homepage.example.com` and `ship.example.com`. Browsers
  only share SHIP's sign-in with a frame on the same site, and only then can the frame hear that a sign-in popup finished.
  On different sites people would have to sign in every time, or couldn't at all, so SHIP opens itself in a new tab there.
  Names a provider hands to different people (for example `alice.gitlab.io` and `bob.gitlab.io`) are different sites.
- **https for both.** Plain http is only accepted for a portal at a private IP address (a test setup at home).
- **Separate addresses.** Never put SHIP on a path of the portal (`homepage.example.com/ship`): they would share cookies and
  storage.

## Pair HomePort with SHIP

1. In HomePort's admin, choose **Connect app** and enter SHIP's address. HomePort reads SHIP's manifest
   (`/.well-known/dock-app.json`) and shows what SHIP offers. Tick what to allow.
2. HomePort opens SHIP's pairing page (`/connect/dock`) in the whole window, never in a frame. Sign in as a SHIP admin if
   asked (it needs a recent sign-in).
3. SHIP shows HomePort's address and each thing it asks for, with what it shares:

   | Capability | What it does | What SHIP shares |
   |---|---|---|
   | Theme | SHIP follows HomePort's light or dark mode and its accent color (on that page only; SHIP's own settings stay) | Nothing |
   | Navigate | HomePort's address follows the SHIP page, and HomePort can open SHIP pages | Which page is open (address and title) |
   | Sections | SHIP's sections in HomePort's bar | The sections the signed-in person may use |
   | Badge | A note on the tab | "Your password expires in 3 days", "Set up your security questions" |
   | Search | SHIP in HomePort's Ctrl+K | What people type there is sent to SHIP, which answers with names and links they may open |
   | Shortcuts | Ctrl+K inside SHIP opens HomePort's search | Only that the keys were pressed |
   | Surfaces | Small SHIP pages on HomePort's own pages, each ticked on its own: **Profile** on HomePort's account page, **Password and security** there too, and **User actions** in HomePort's user editor (for SHIP admins, and only with the admin console allowed) | Only what the person signed in to SHIP may see there |

   Untick anything you don't want. The rest are SHIP's own choices:
   - **Search the directory too:** users, groups and devices, for admins searching in HomePort. Off by default: search
     covers SHIP's pages only.
   - **Also allow the admin console in HomePort:** the directory admin console and the helpdesk inside the tab. On by
     default. `Ship__Hosting__FrameScope=SelfService` on the container turns it off for every portal.
   - **Also allow account and password pages in HomePort:** signing in, changing a password and the other pages that take
     a password, inside the tab, so SHIP feels like part of HomePort. With the console allowed too, password resets for
     others, new and copied users, kids' accounts and most Settings work in the tab as well. On by default only when
     HomePort uses https and has the exact same DNS host as SHIP (ports may differ). Different DNS names start off,
     including `homepage.example.com` and `ship.example.com`: without the Public Suffix List, SHIP can't reliably confirm
     they share a site. An admin can tick it after checking that both names are under a domain they control.
   - **Everything works inside HomePort:** shown with the two above ticked, off unless you tick it (see below).
4. Choose **Allow**. SHIP saves the pairing in its policy (Settings, Docking), records who did it (event 8001 on the DC and
   8021 in the portal's log), and sends you back to HomePort, which checks that SHIP really lets it frame SHIP before it
   creates the tab.

If HomePort asks to connect again (for example after an update that asks for more), SHIP's page starts from what HomePort
may do now: what it already had stays ticked, anything new starts unticked, and **Cancel** leaves the pairing as it was.
HomePort may also list the browser features it lets SHIP's frame use (such as copying to the clipboard); SHIP shows them
for information.

You can change these choices later per portal in **Settings, Docking** (under Paired portals: **Allow the admin
console**, **Account and password pages** and **Everything works inside the portal**). Turning the account and password
pages on or off is recorded (events 8026 and 8027 in the portal's log), and everything working inside (8033 and 8034).
Portals paired before account and password pages existed start with them off.

If HomePort's admin chose to tell SHIP which directory account is signed in to HomePort, and that's someone other than
the person signed in to SHIP in the tab (a shared computer, say), SHIP shows **You're signed in to SHIP as** that person
with **Switch account** instead of their pages, sections and search. Switch account signs out of SHIP and goes to sign-in.
It's only a hint: SHIP never signs anyone in from it, and sessions signed in before this update don't take part.

To unpair, open **Settings, Docking** in SHIP and choose **Unpair** next to the portal. HomePort then says SHIP no longer
allows being shown there.

## SHIP on HomePort's own pages (surfaces)

With **Surfaces** allowed, HomePort shows small parts of SHIP where people look for them: your profile and your password
and security on HomePort's account page, and a user's status and actions in HomePort's user editor (for SHIP admins,
when the admin console is allowed too). They show only what the person signed in to SHIP may see; without a SHIP session
they say "Sign in to SHIP". A link in one opens SHIP's tab at that page. Protected accounts (Domain Admins and the like)
are shown read-only there, with **Manage in SHIP** for changes.

If SHIP's admin turned on [Sign people in automatically](Sign-in-with-Microsoft#5-turn-it-on-in-ship), someone signed in
to Microsoft sees their surfaces (and SHIP's tab) without pressing "Sign in", in browsers that send Microsoft's cookies to
a frame ([which](https://github.com/joshlove007/SHIP/blob/main/docs/entra.md#signing-in-automatically)).

When a security card asks you to sign in again, it brings you back to that card on HomePort's page. If the portal isn't
allowed the account and password pages, sign-in opens in SHIP's own window instead. Changing your password in place
refreshes the password card's status and expiry.

## Always open SHIP inside HomePort

With this on, going to SHIP's own address (`https://ship.example.com/me`, a bookmark, a link to such a page) opens that page
inside HomePort, so the two act like one app. Sign-in, password and security links from emails stay in SHIP. It's **off** until you turn it on: tick **Always open SHIP inside HomePort**
on the pairing page, or later in **Settings, Docking**, under Paired portals. Only one portal can have it on, and each
change is recorded (events 8031 and 8032 in the portal's log).

SHIP also needs to know its tab's path in HomePort: `/tab/SHIP` unless you name the tab something else (use `%20` for a
space). SHIP sends the browser to the portal's address followed by that path and `?at=` with the page, for example
`https://homepage.example.com/tab/SHIP?at=%2Fme`. It can only ever go to the paired portal.

Before going, SHIP shows a short "Opening SHIP in HomePort" page for 3 seconds. **Stay here** on it keeps SHIP by itself
until you close the browser. HomePort's "Open in a new window" does the same by adding `dock_standalone=1`.

**If HomePort is down**, add `?standalone=1` to a SHIP address (`https://ship.example.com/?standalone=1`). SHIP then stays
by itself until you close the browser; `?standalone=0` ends that sooner.

Only SHIP's everyday pages go: Home, My profile, People, My family, the helpdesk and the admin console (those two only
when the portal may show the admin console). With **Everything works inside HomePort** on, every SHIP page goes, Settings
and setup included, and Change password when you're signed in to SHIP; only the sign-in pages (with forgotten password and
username and registration) and email links stay. Otherwise these stay at SHIP's own address:

- sign-in and its steps, passwords, registration, setup, and every Settings page, so you can always turn this off (with
  everything inside, `?standalone=1` is the way to SHIP by itself);
- pairing and sign-in with SHIP (`/oidc`), always;
- pages that only open in SHIP's own window or need account and password pages (above), and quick actions such as a
  password reset from the palette;
- any address carrying something besides a page's own tabs, searches and filters, such as a link with a token or code;
- links followed from HomePort or from SHIP itself (**Open in a new tab**, **Manage in SHIP**, the small sign-in
  windows);
- the page you land on right after signing in at SHIP's own address, Sign in with Microsoft included;
- downloads, pictures, and anything that isn't a browser tab loading a page.

Signed-out visitors go to HomePort too: it asks them to sign in as it normally does, then opens the page. If the same page
is asked for again within a few seconds, SHIP shows it itself, so the two can't send the browser back and forth. An
installed SHIP app opens HomePort as well.

## What stays in SHIP's own window

Inside a frame you can't see SHIP's address, so a compromised portal could cover the frame with a look-alike or steer a
click. How much SHIP keeps out of the frame depends on the portal's choices.

**With Everything works inside HomePort** (with the admin console and the account and password pages allowed), nothing
sends you to SHIP's own window: all of Settings, setup, Delegate control, importing users, BitLocker key search, LAPS and
BitLocker reveals, deleting, renaming, restoring, bulk changes and the "Wasn't me" link page work in the tab, and
**Settings** is one of SHIP's sections; HomePort can open SHIP's sign-in, registration, reset and setup pages too. To make
up for not seeing SHIP's address, right before a dangerous change SHIP asks for a code from your authenticator app (or your
password if you have none), and the portal's log names HomePort (event 8028). The guards below apply too. Only HomePort
pairing (`/connect/dock`) and Microsoft sign-in (a small window that returns to the same page) stay outside the tab. A
browser doesn't offer to install SHIP from inside a tab, and after unpairing the broker or turning off direct LDAP, finish
setup in SHIP's own window (the paired portals were kept there).

**Your security phrase.** SHIP picks three words for each such portal on its own and shows them in **Settings, Docking**
(open it in SHIP's own window to read it there, and change it if you like). Inside the portal, SHIP admins see it on
trust, setup, admin, profile and password pages and when confirming a change. The portal is never told it, so if a
"SHIP" page inside the portal asks for your password or a code without your phrase, it isn't SHIP.

If you don't want that banner inside HomePort, switch off **Show the security phrase inside the portal** for it in
**Settings, Docking** (next to Everything works inside; it's on unless you switch it off, and each change is recorded,
events 8035 and 8036). The whole banner then goes, and nothing inside HomePort tells SHIP's own pages from a copy.

A new pairing has it off: tick **Everything works inside HomePort** on SHIP's pairing page (it shows once the console and
account and password pages are both ticked), or **Everything works inside the portal** in Settings, Docking. A portal an
admin had already allowed both, on SHIP's pairing page, has it turned on once when the broker is updated (event 8010 on
the DC); switch it off in Settings, Docking.

**Without the account and password pages** (the default for portals on another site or on http, and for portals paired
before they existed):

- **Passwords are never typed into the frame.** Sign-in (including the authenticator code), change password, forgotten
  password, setting a password from a helpdesk link and registration open in a small window at SHIP's own address. When
  you finish there, the tab carries on by itself (or press **Finished? Reload**). So a password box *inside* that portal is
  always a fake.
- Resetting someone else's password, creating or copying users, kids' accounts and Settings open in SHIP's own tab.

**With it**, SHIP is part of the portal: those pages and actions work in the tab, and SHIP drops its own "Open in a new
tab" links and its app tiles (the portal is your launcher). **Sign out of SHIP** moves onto My profile. To make up for not
seeing SHIP's address:

- Each of those pages lets in only the portals allowed it (its own CSP), never every paired portal.
- Buttons that change a password, an authenticator, recovery details, an account or Settings only take a click you made,
  with the tab focused and the button in plain sight for at least half a second. Otherwise SHIP says **Click again to
  confirm**. Firefox and Safari can't tell SHIP whether something covers the tab, so there each such click also asks for
  a code from your authenticator app (or your current password if you have none).
- Setting someone else's password in the tab only starts once HomePort has introduced itself to SHIP (its Dock welcome).
  Until then, it opens in SHIP's own window.
- Inside the tab, password resets for others, changes to protected accounts, removing your authenticator app and making
  new recovery codes also ask for a code from your authenticator app, if you have one.
- The portal's log names the portal each such change was made in (event 8028).

**Never in a frame without Everything works inside:** the setup wizard, the "Wasn't me" link from a security email,
Delegate control, importing users, BitLocker key search, showing a LAPS password or a BitLocker key, deleting, renaming or
restoring objects, bulk changes, and the Settings that decide who may do what: Docking,
Directory admin (the admin group and allowed networks), Sign in with Microsoft, Authenticator app, Audit forwarding,
General (the site and its home portal link), Notifications (the address emails link to), the broker or Direct LDAP
connection, and Import from PWM. Pairing and the Microsoft sign-in itself (Microsoft refuses frames, so it stays a small
window) are never in a frame.

SHIP never tells the portal a token or secret from its addresses: for pages like sign-in, set password or "Wasn't me" it
sends the page's path alone.

Passkeys (planned) would make sign-in phishing-resistant on top of this. Dock 1.1 keeps passkeys at the top level until a
later revision covers them inside frames, so the iframe doesn't delegate them.

## The iframe

HomePort sets this up itself. For another portal, frame SHIP like this:

```html
<iframe src="https://ship.example.com/" name="dock-v1" referrerpolicy="no-referrer"
        sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads allow-modals"
        allow="clipboard-write"></iframe>
```

- `allow-popups` and `allow-popups-to-escape-sandbox` are needed for the sign-in and password windows.
- `allow-downloads` is for CSV exports, reports, the import template and recovery codes; `allow-modals` for printing
  recovery codes. SHIP's manifest asks for both (`embed.sandbox`).
- `clipboard-write` is for the copy buttons (recovery codes, the authenticator key, set-password links).
- Never add `allow-top-navigation`.
- Don't cover, fade, blur or transform the frame (or what holds it) while it's in use: browsers then report SHIP's buttons
  as not visible, and sensitive ones keep asking to click again.

## Portals that don't speak Dock

Organizr, Homepage and others can still show SHIP: add their origin with `Ship__Hosting__FrameAncestors__0` (see
[deployment.md](https://github.com/joshlove007/SHIP/blob/main/docs/deployment.md)). SHIP then shows a slim row with its sections, search, the theme and your account
instead of its top bar. Password pages still open in their own window.

## Troubleshooting

- **The tab says SHIP refused to connect.** The portal isn't paired (or was unpaired), or it shows a console page while
  the console isn't allowed for it. Pair again, or open SHIP in a new tab.
- **The tab asks to sign in every time.** The portal and SHIP aren't on the same parent domain.
- **Nothing happens after signing in in the small window.** Press **Finished? Reload** in the tab. A browser that blocks
  popups opens a new tab instead, which works the same way.
- **A button keeps saying "Click again to confirm".** Something covers or fades the tab, or it was only just shown. Wait a
  moment and click again; if it never goes through, check that the portal doesn't put anything over SHIP's frame.
- **Password pages still open in a small window.** The portal isn't allowed the account and password pages (Settings,
  Docking), or the browser hasn't said yet which portal it is (Firefox waits for the portal's Dock welcome).
- **SHIP always jumps to HomePort and HomePort doesn't work.** Add `?standalone=1` to SHIP's address, then turn **Always
  open SHIP inside this portal** off in Settings, Docking.
- **HomePort opens, but not on SHIP's tab.** Check **SHIP's tab in the portal** in Settings, Docking against the tab's
  address in HomePort.
