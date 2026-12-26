# Product

Remozio lets a person run a command as root on their own Mac and answer on their phone. It replaces typing an administrator password in a terminal.

This file says who Remozio is for and what it must do. [DESIGN.md](DESIGN.md) says how it looks. [MOTION.md](MOTION.md) says how it moves.

## Who uses it

Developers and people who manage their own Macs.

- They set it up once.
- They may answer requests many times a day.
- They look at everything else rarely, often because something is wrong.

These three points come from the design work. The owner has not confirmed them, and nobody has measured them.

## What each app is for

| App | Main job | Everything else |
|---|---|---|
| Phone | Show exactly what will run, then take an answer | Paired Macs, history, settings |
| Mac | Say if approvals work now, and what to do if they do not | Setup, pairing, paired phones, recovery |

## Promises that a design change must keep

- The exact command is always readable, with its escapes. The end of a long command must be reached before Approve works.
- Each approval needs a strong biometric check on an unlocked phone.
- Doing nothing never runs a command.
- Deny is at least as easy to reach as Approve. No swipe can approve.
- The Mac owns the time limit. The phone shows a result only when the Mac confirms it.
- A finished request shows no command.
- A push message contains no request content. Nothing appears over the lock screen.
- The approval window blocks screenshots and other windows on top of it.
- The person types the last five characters of the pairing code on the Mac.

## Words

Use short sentences and common words. Say what happened, then what to do. Use the same word for the same thing in both apps: request, command, phone, Mac, pair, Approve, Deny.

Do not say that something works when the app only assumes it. "Ready" means that the services run and a phone is paired. It does not mean that the phone is reachable.
