# Remozio

Remozio is a prototype that lets one Android app approve requests from several Macs. Production approval is not implemented yet.

The proposed app supports privileged commands, 1Password, and Little Snitch. It shows request details and requires biometrics where needed.

The [accepted implementation limits](docs/design-decisions.md) record the threat-model changes that the user approved on 2026-10-03.

The [Remozio specification](https://remozio-plan.seebrock3r.chatgpt.site/) describes the proposed architecture, app experience, and open questions.

[PRODUCT.md](PRODUCT.md), [DESIGN.md](DESIGN.md) and [MOTION.md](MOTION.md) say what both apps must do, how they look and how they move.

## Repository contents

The repository contains experiments, protocol code, and partial native apps.

- The [experiment sequence](docs/experiments/README.md) and [Mac XPC experiment](docs/experiments/macos-xpc.md) record measured results and reproducible checks.
- The [protocol modules](protocol/README.md) use shared encoding fixtures in Swift and Kotlin.
- The [shared host core](host/shared-core/README.md) provides decision verification used by the Mac authority, with tests for both Mac and Linux.
- The [Linux host proposal](docs/linux-host-contract.md) and [Linux validation guide](docs/linux-validation.md) track Ubuntu experiments and the remaining hardware and integration gates.
- The [Android app](android/README.md) pairs with Macs and receives signed command requests and status over an authenticated connection. It supports biometric approval and decline without biometrics. Installed Mac and Pixel testing is pending.
- [Mac audit retention](docs/macos-audit-retention.md) explains when the Mac removes older audit history and how the phone sees gaps.
- The [native Mac app](macos/app/README.md) has a main window, a menu bar entry, and Settings.
- The [iOS app](docs/ios-app.md) imports a pairing invitation, shows its claims, and can test the connection up to the comparison code. It does not pair yet.

## Local and pull request checks

Run the automated checks for your host:

```sh
./scripts/check-local.sh
```

Linux runs Python, Swift protocol and shared host tests, portable Kotlin/phone
tests, and Android unit tests, debug assembly and lint. macOS also runs the native
builds, tests and experiments, then the Swift/Kotlin interoperability suite using its freshly built
Mac peers. Mac interoperability runs in CI for Linux contributions.

Both hosts require JDK 21 and the Android SDK described in the
[Android build guide](android/README.md). Linux needs Python 3.11 or later and Swift 6.2 or later
on `PATH`; see the [Linux Swift setup](docs/experiments/linux-swift-protocol.md).
macOS needs Python 3.13 or later, because CPython provides `os.waitid` on macOS only
from 3.13, and the supported Xcode toolchain. This command is a manual local gate;
no Git hook is installed.

Pull requests use the repository's [babysit skill](.agents/skills/babysit-pr/SKILL.md).
CI covers Python, Linux Swift protocol, Mac builds, Mac interoperability,
Kotlin protocol tests, and Android builds and lint. On a pull request it runs only
the jobs that the change needs, and the watcher requires the Selected checks job,
which passes only when every selected job passed. The watcher does not wait for a
Codex review (`codex.enabled` is `false` in the skill's `config.json`). The
[CI coverage table](docs/linux-validation.md#local-gate-and-ci-coverage) maps each
local check to its CI job. Device-dependent and Mac GUI checks still require the
interactive sessions named in their experiment procedures.

The [Mac CI cache guide](docs/ci-build-cache.md) explains compiler reuse, timestamp
validation, and how to compare cold and cached runs without skipping checks.
