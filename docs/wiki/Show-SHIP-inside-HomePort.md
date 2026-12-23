# Show SHIP inside HomePort

SHIP can be a tab in a home portal. With **HomePort** (or any portal that speaks the [Dock protocol](https://github.com/joshlove007/OwnWaters-Dock))
it feels like one app: one top bar (the portal's), SHIP's sections in it, one Ctrl+K search, the portal's light or dark
mode, deep links that survive a refresh, and a badge on the tab when a password expires soon. Other portals (Organizr,
Homepage) can show SHIP in a frame too, with SHIP's own slim row of sections.

It's off until you pair a portal.

## Before you start

- **Same parent domain.** Put both under one domain, for example `homepage.example.com` and `ship.example.com`. Browsers
  only share SHIP's sign-in with a frame on the same site, and only then can the frame hear that a sign-in popup finished.
  On different sites people would have to sign in every time, or couldn't at all, so SHIP opens itself in a new tab there.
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
   | Theme | SHIP follows HomePort's light or dark mode | Nothing |
   | Navigate | HomePort's address follows the SHIP page, and HomePort can open SHIP pages | Which page is open (address and title) |
   | Sections | SHIP's sections in HomePort's bar | The sections the signed-in person may use |
   | Badge | A note on the tab | "Your password expires in 3 days", "Set up your security questions" |
   | Search | SHIP in HomePort's Ctrl+K | What people type there is sent to SHIP, which answers with names and links they may open |
   | Shortcuts | Ctrl+K inside SHIP opens HomePort's search | Only that the keys were pressed |

   Untick anything you don't want. Two more choices are SHIP's own:
   - **Search the directory too:** users, groups and devices, for admins searching in HomePort. Off by default: search
     covers SHIP's pages only.
   - **Also allow the admin console in HomePort:** the directory admin console and the helpdesk inside the tab. On by
     default. `Ship__Hosting__FrameScope=SelfService` on the container turns it off for every portal.
4. Choose **Allow**. SHIP saves the pairing in its policy (Settings, Docking), records who did it (event 8001 on the DC and
   8021 in the portal's log), and sends you back to HomePort, which checks that SHIP really lets it frame SHIP before it
   creates the tab.

To unpair, open **Settings, Docking** in SHIP and choose **Unpair** next to the portal. HomePort then says SHIP no longer
allows being shown there.

## What stays in SHIP's own window

Inside a frame you can't see SHIP's address, so a compromised portal could cover the frame with a look-alike. SHIP
keeps everything that matters out of the frame:

- **Passwords are never typed into the frame.** Sign-in (including Sign in with Microsoft and the authenticator code),
  change password, forgotten password, setting a password from a helpdesk link and registration open in a small window at
  SHIP's own address. When you finish there, the tab carries on by itself (or press **Finished? Reload**). So a password
  box *inside* the portal is always a fake.
- **Sensitive actions** open in SHIP's own tab even where the console is allowed: resetting someone else's password,
  showing a LAPS password or a BitLocker key, Delegate control, creating, copying or importing users, kids' accounts,
  Settings, the setup wizard and the "Wasn't me" link from a sign-in alert. Where the console page itself is allowed, setting a password for someone else (the
  helpdesk, My family) says to open SHIP in a new tab instead of showing the password box.
- **Pairing** itself is never framed.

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
- `clipboard-write` is for the copy buttons (recovery codes, the authenticator key).
- Never add `allow-top-navigation`.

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
