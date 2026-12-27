# Android overlay checks

The live request and the live pairing comparison must hide windows that other apps draw over them. If Android refuses that, they must offer only a way to close.
Two test tools show this on a phone. They cover the overlay part of rows 3 and 11 in the attended Mac and Pixel run (#1062).

| Tool | What it is |
| --- | --- |
| **Overlay test** | A separate app in `android/overlay-fixture`. It draws one yellow band with the text "TEST OVERLAY". The band takes no touches and reads nothing. The app has no release build, and the Remozio app does not contain it. |
| Refused protection | A debug build of Remozio without the `HIDE_OVERLAY_WINDOWS` permission. Android itself then refuses `setHideOverlayWindows`. The app code is the same, and the release build ignores the option. |

Use a designated test phone. Set `ANDROID_HOME`. If more than one device is connected, set `ANDROID_SERIAL`.
Note the commit and the output of `shasum -a 256` for each APK with the result.

## Overlay test app

Install and allow it:

```sh
./gradlew :overlay-fixture:assembleDebug
adb install -r android/overlay-fixture/build/outputs/apk/debug/overlay-fixture-debug.apk
adb shell appops set dev.sebastiano.remozio.overlayfixture SYSTEM_ALERT_WINDOW allow
```

Without the last command, use the button **Allow display over other apps** in the app.

1. Open **Overlay test** and tap **Show the overlay**. The band stays when you leave the app.
2. Check that an ordinary screen shows the band. For example, open the synthetic comparison of the debug app:

   ```sh
   adb shell am start -n dev.sebastiano.remozio.android.debug/dev.sebastiano.remozio.android.PairingPreviewActivity --es scene compare
   ```

3. Start a real pairing. The band must go away when the comparison code appears, and come back after you leave the comparison.
4. Open a disposable live request. The band must go away while the request is open, and come back after you close it.

Android hides the band only while a protected window is visible. If the band does not come back, check that **Overlay test** still runs before you accept the result.

Stop it with **Hide the overlay**, or with the first command. Remove it with the second:

```sh
adb shell am force-stop dev.sebastiano.remozio.overlayfixture
adb uninstall dev.sebastiano.remozio.overlayfixture
```

## Refused protection

Build it on the computer that built the debug app on the phone. The signing key is then the same, so the build replaces the app and keeps its pairings.

```sh
./gradlew -PremozioRefuseOverlayProtection=true :android-app:assembleDebug
adb install -r android/app/build/outputs/apk/debug/android-app-debug.apk
adb shell dumpsys package dev.sebastiano.remozio.android.debug | grep versionName
```

The version name ends with `-overlay-refused`.

1. Start a real pairing. Instead of the code, the sheet must show "Could not protect the comparison window" and only **Cancel**.
2. Open a live request. The sheet must show "Remozio can't show this request safely on this phone." and only **Close**.

Then build again without the option, install it, and check that the version name has no `-overlay-refused`.

If `adb` reports `INSTALL_FAILED_UPDATE_INCOMPATIBLE`, the signing keys differ. Do not uninstall the app, because that deletes its pairings. Build on the other computer.

## Automated check

`PairingComparisonProtectionTest` opens the live comparison window with a synthetic code. In the normal debug build it expects the comparison. In the refused build it expects only the close action. Each build skips the test for the other one.

```sh
./gradlew :android-app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=dev.sebastiano.remozio.android.enrollment.PairingComparisonProtectionTest
```

Run it again with `-PremozioRefuseOverlayProtection=true`. Use an emulator: this Gradle task can uninstall the app afterwards, and that deletes its pairings.

## Emulator results

On an Android 17 emulator (2026-12-25), the visibility of the band came from `dumpsys window windows`:

| Screen | Normal build | Refused build |
| --- | --- | --- |
| Synthetic comparison | visible | not checked |
| Live comparison window, synthetic code | hidden | only **Cancel** (automated test) |
| Request window, no matching request | hidden | visible, only **Close** |
| After leaving the window | visible | visible |

This does not replace the attended run. It used no Mac, no real pairing, no real request and no biometrics. It covers only the compact sheet, not the wide dialog, and no screenshots, recording or casting.
