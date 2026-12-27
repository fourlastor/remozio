# Motion

Movement shows where something came from. It never makes a person wait.

**People may use the approval sheet many times a day.** For this reason it has only the normal movement of an Android sheet. Nothing bounces, pulses or celebrates.

## Rules

- Use the standard motion of the platform. The phone sets `MotionScheme.standard()` in `ui/Theme.kt`. The Mac app adds no motion of its own.
- The answers work as soon as they are visible. No animation delays Deny.
- The time left changes as text. It does not blink, and its color does not change.
- A result appears when the Mac confirms it, not when an animation ends.
- With animations turned off, every step still works and shows the same information.

## Forbidden

Loops that only decorate, shaking, confetti, a swipe that approves, and any movement of the command while a person reads it.
