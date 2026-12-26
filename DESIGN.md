# Design

Remozio looks calm and exact, and takes only the space that it needs. The command is the most important thing on the screen.

## One idea for both apps

**A command between two lines.** The command, or the pairing code, stands between two thin lines. Nothing else on the screen is set in that typeface. The app icon is the same picture: two lines with a command between them.

## Show less first

- The approval sheet shows who asks, the command, the folder, the time left and the two answers. Everything else is behind **Details**. The environment and other technical facts are one step further.
- The request list shows what waits first, on the bright surface. Finished requests are quiet and below.
- The list says "Nothing is waiting." only when every Mac is connected. Otherwise it names the Mac, its state and one action, below the requests that wait.
- A request whose time ran out says "Time ran out" and is below the requests that the user can still answer.
- A result uses the words on the buttons: Approved, Denied.
- The sheet is as tall as its content. It is never a full screen by default.
- Pairing shows one main button. The other way to pair is behind a text button.
- The Mac window shows a state, one sentence, and one button when there is something to do.

## Color

One accent, a dark petrol green. Neutral surfaces. Red is only for something wrong.

| Role | Light | Dark |
|---|---|---|
| Accent | `#0F4A50` | `#93CDCB` |
| Text on accent | `#FFFFFF` | `#05282B` |
| Phone background | `#F1F3F3` | `#0D1011` |
| Phone sheet | `#FFFFFF` | `#1A1F21` |
| Text | `#14191B` | `#E8ECEC` |
| Quiet text | `#535E62` | `#A4AFB2` |

The Mac app uses the system colors for text and surfaces. Color never carries a meaning alone. A word always says the same thing.

`ThemeContrastTest` and `LookTests` check the WCAG AA contrast of these pairs.

## Type

The system typeface sets all text. IBM Plex Mono sets only commands and codes, because `0` and `O`, and `1`, `l` and `I`, are easy to tell apart. Its license is in both apps.

## Shape and space

- Flat rows between lines. No cards inside cards.
- Small corners: 8 dp on phone buttons, 14 dp on phone sheets. The Mac uses its own controls.
- 20 dp or 20 points between the content and the edge.

## Components

The phone has them in `ui/Theme.kt`, `ui/Controls.kt` and `requests/ApprovalSheet.kt`. The Mac has them in `App/Look.swift`.

| Component | Rule |
|---|---|
| Answers | Deny on the left and Approve on the right, with the same size. They stay on the screen while the command scrolls. |
| Main button | One filled button on a screen at most. |
| Requester | The name of the program and a tile with its first letter. The real icon needs new data from the Mac. |
| Menu bar mark | Solid when Remozio runs. Hollow when it does not. The menu says it in words. |

## Accessibility and window sizes

- Touch targets are at least 48 dp.
- Everything works with 200% text, with a keyboard, and with TalkBack or VoiceOver. Escape closes a sheet.
- A screen reader reads pairing codes one character at a time.
- From 840 dp, the request list shows two columns. From 600 dp, the navigation moves to the side.
- When a window is too low for the answers and the command, the answers scroll with the content.

## Forbidden

- Shields, padlocks, keyholes, fingerprint pictures and people in hoods.
- Green text on black, fake terminals, scan lines and circuit patterns.
- Blue gradients, hazard stripes, military words, glass blur and glow.
- Large rounded cards, grids of tiles and emoji.
- Text that explains the interface.
- Decoration in the approval sheet. A look that works only in dark mode.
