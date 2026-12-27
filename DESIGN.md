# Design

Remozio looks calm and exact, and takes only the space that it needs. The command is the most important thing on the screen.

## One idea for both apps

**A command between two lines.** The command, or the pairing code, stands between two thin lines. Nothing else on the screen is set in that typeface. The app icon is the same picture: two lines with a command between them. The phone also draws it on the screen of each Mac.

## Show less first

- The approval sheet shows who asks, the command, the folder, the time left and the two answers. Everything else is behind **Details**. The environment and other technical facts are one step further.
- **Requests** starts with one card. It says what is true now, and the Macs stand on a line in it. When a request waits, the card turns amber and has the **Review** button. Finished requests are below, in groups by day.
- The card says "Nothing is waiting" only when every Mac is connected. When some Macs answer, it speaks only for them. A Mac out of reach has its state and its action on the **Macs** tab. It appears on **Requests** only when no Mac answers.
- A request whose time ran out says "Time ran out" and is below the requests that the user can still answer.
- A result uses the words on the buttons: Approved, Denied.
- The home screen widget shows the paired Macs on their line. When a request waits, it turns amber and names the Mac, never the command. It never says that nothing waits, because the phone cannot know that while the app is closed. It names Macs, so it stays off the lock screen.
- The sheet is as tall as its content. It is never a full screen by default.
- Pairing shows one main button. The other way to pair is behind a text button.
- Each step of the pairing sheet has its own title, one sentence, and the drawn Mac on its line. The screen of the Mac is empty while the pairing goes on. It shows the app sign when the Mac is paired, and it is off when the pairing stopped. While the phone waits, the line itself shows the progress.
- The Mac window shows a state, one sentence, and one button when there is something to do.

## Color

One accent, a dark petrol green. Neutral surfaces with a little green in them. On the phone, amber is only for a request that waits. Red is only for something wrong.

| Role | Light | Dark |
|---|---|---|
| Accent | `#0F4A50` | `#93CDCB` |
| Text on accent | `#FFFFFF` | `#05282B` |
| Phone background | `#EFF3F2` | `#0F1414` |
| Phone navigation bar | `#DFE7E5` | `#1B2222` |
| Phone rows | `#FFFFFF` | `#1D2525` |
| Waiting request | `#FFDEA6` | `#40300A` |
| Phone sheet | `#FFFFFF` | `#1A1F21` |
| Text | `#14191B` | `#E8ECEC` |
| Quiet text | `#535E62` | `#A4AFB2` |

The Mac app uses the system colors for text and surfaces. Color never carries a meaning alone. A word always says the same thing.

`ThemeContrastTest` and `LookTests` check the WCAG AA contrast of these pairs.

## Type

The system typeface sets all text. IBM Plex Mono sets only commands and codes, because `0` and `O`, and `1`, `l` and `I`, are easy to tell apart. Its license is in both apps.

## Shape and space

- The phone uses the standard Android parts: a top app bar with an Up arrow, grouped rows, a navigation bar with its own surface, and a floating button for **Pair a Mac**.
- One card at most on a screen, at the top. No cards inside cards. The Mac uses flat rows between lines.
- 8 dp corners on phone buttons, 14 dp on phone sheets, 28 dp on the card. The Mac uses its own controls.
- 16 dp between a group of rows and the edge of the phone. 20 dp in the approval sheet. 20 points on the Mac.

## Components

The phone has them in `ui/Theme.kt`, `ui/Page.kt`, `ui/MacDrawing.kt`, `ui/Controls.kt`, `requests/ApprovalSheet.kt` and `widget/WidgetViews.kt`. The Mac has them in `App/Look.swift`.

| Component | Rule |
|---|---|
| Answers | Deny on the left and Approve on the right, with the same size. They stay on the screen while the command scrolls. |
| Main button | One filled button on a screen at most. When several requests wait, each has its own Review button. |
| Requester | The name of the program and a tile with its first letter. The real icon needs new data from the Mac. |
| Drawn Mac | Its shape follows the model that the Mac sent. An unknown model gets a plain screen. Its screen or its light is petrol when it works, petrol without the app sign while the phone still checks, amber when it asks, and gray when the phone cannot reach it. Words next to it say the same. |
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
- Grids of tiles, large pictures without a meaning, and emoji.
- Text that explains the interface.
- Decoration in the approval sheet. A look that works only in dark mode.
