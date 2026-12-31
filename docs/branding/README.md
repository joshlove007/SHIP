# SHIP branding

The mark is a shield with a ship's wheel on it, and the wheel's hub is a keyhole. Shield for security, helm for "you
steer your own directory", keyhole for identity. The right half of the shield is slightly darker to give it a bit of depth.

## Files

| File | What it is |
| --- | --- |
| `ship-mark.svg` | The mark on its own (64x64 viewBox). Same file as `src/Ship.Portal/wwwroot/ship-logo.svg`, which the app bar and favicon use. |
| `ship-logo-light.svg` | Mark + wordmark + tagline, for light backgrounds. |
| `ship-logo-dark.svg` | Same lockup for dark backgrounds. |
| `ship-mark-512.png`, `ship-mark-128.png` | PNG renders of the mark (transparent background). |
| `social-preview.png` | 1280x640 image for GitHub's social preview (Settings > General > Social preview). |
| `social-preview.html` | Source for the social preview: the dark lockup, a line of text and a screenshot from `docs/screenshots`. |

All text in the SVGs is converted to outlines, so they don't depend on installed fonts. The wordmark is set in
[Sora](https://fonts.google.com/specimen/Sora) Bold and the tagline in [Inter](https://rsms.me/inter/) Medium (both
SIL Open Font License).

## Colors

| Use | Hex |
| --- | --- |
| Mark gradient start (top left) | `#2563eb` |
| Mark gradient end (bottom right) | `#0d9488` |
| Shield shading (right half) | `#0f172a` at 14% |
| Wordmark on light | `#0f172a` |
| Tagline on light | `#475569` |
| Wordmark on dark | `#f8fafc` |
| Tagline on dark | `#94a3b8` |

These line up with the portal's MudBlazor theme (primary blue, teal accent, navy app bar).

## Design tokens

The colors, corners, shadows and type the portal uses are in [tokens.md](tokens.md), shared with HomePort and Rigging so they
apps look like siblings. It's a copy of HomePort's file; change both together (the file says how). The portal's values
live in `src/Ship.Portal/Components/Layout/ShipTheme.cs` and `src/Ship.Portal/wwwroot/app.css`. The font is Inter
Variable, self-hosted in `src/Ship.Portal/wwwroot/fonts` with its license (SIL Open Font License 1.1).

## Usage

- Keep some clear space around the mark, roughly the width of the keyhole hub on every side.
- The mark works from 16 px up and on both light and dark backgrounds, so there's no separate monochrome version yet.
- Don't recolor, stretch or rotate it, and don't put the mark on a busy photo.
- To re-render the PNGs, any SVG renderer works. For example with Docker:

  ```sh
  docker run --rm -v "$PWD:/w" -w /w alpine sh -c "apk add --no-cache rsvg-convert >/dev/null && \
    rsvg-convert -w 512 -h 512 ship-mark.svg -o ship-mark-512.png && \
    rsvg-convert -w 128 -h 128 ship-mark.svg -o ship-mark-128.png"
  ```

- To re-render the social preview, open `social-preview.html` in a headless browser at 1280x640 and take a screenshot. The
  comment at the top of the file has a one-line Playwright command for it.
