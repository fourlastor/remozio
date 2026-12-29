#!/usr/bin/env python3
"""Join the real frontend, authority journal and native target without installing services."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import tempfile
import time

from macos_fixture_cleanup import retire_owned_tree

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "experiments/command-frontend"
NATIVE = ROOT / "macos/core/Sources/RemozioMach"
BUILD = ROOT / ".build/live-command-frontend"
TRIALS = 3
# How the caller of a started command goes away, what it asked for that case, and if the command finishes.
LOST_CALLERS = {"lost-closed-continue": True, "lost-paused-continue": True, "lost-killed-continue": True,
                "lost-interrupt-continue": False,
                "lost-stopped-continue": False, "lost-closed-key-terminal": True,
                "lost-closed-shell-prompt": False, "lost-closed-shell-working": True,
                "lost-closed-full-screen": False, "lost-closed-terminate": False, "lost-killed-terminate": False,
                # The same callers, with the output in a pipe or a socket that nobody reads after they are gone.
                "lost-closed-continue-pipe": True, "lost-paused-continue-pipe": True, "lost-killed-continue-pipe": True,
                "lost-killed-continue-socket": True, "lost-killed-terminate-pipe": False}


def build():
    BUILD.mkdir(parents=True, exist_ok=True)
    arguments = ["swift", "build", "--package-path", str(PACKAGE), "--triple", "arm64-apple-macosx26.0",
                 "--disable-keychain", "--disable-netrc", "--product", "LiveCommandFixture"]
    result = subprocess.run(arguments, capture_output=True, text=True)
    log = BUILD / "swift-build.log"
    log.write_text(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f"Live frontend build failed; see {log}\n{result.stdout}{result.stderr}")
    location = subprocess.run(arguments + ["--show-bin-path"], check=True, capture_output=True, text=True)
    binary = Path(location.stdout.strip()) / "LiveCommandFixture"
    sources = {
        "monitor": [PACKAGE / "live-monitor.c", NATIVE / "CommandProcess.c",
                    NATIVE / "CommandChildSpecification.c", NATIVE / "CommandMonitorProtocol.c",
                    NATIVE / "CommandOutputRelay.c"],
        "child": [PACKAGE / "live-child.c", NATIVE / "CommandChildSpecification.c"],
        "target": [PACKAGE / "live-target.c"],
        "supervisor": [PACKAGE / "job-supervisor.c"],
    }
    helpers = {}
    for name, paths in sources.items():
        path = BUILD / name
        compiler = subprocess.run(["xcrun", "clang", "-target", "arm64-apple-macos26.0", "-Wall", "-Wextra", "-Werror",
                                   "-DREMOZIO_OWNED_LIVE_FIXTURE=1", "-I", str(NATIVE / "include"),
                                   *(str(item) for item in paths), "-o", str(path)], capture_output=True, text=True)
        if compiler.returncode:
            raise RuntimeError(f"{name} build failed: {compiler.stdout}{compiler.stderr}")
        helpers[name] = path
        # Finish first-launch policy evaluation before starting bounded request deadlines.
        probe = subprocess.run([str(path)], capture_output=True, timeout=15)
        if probe.returncode != 64:
            raise RuntimeError(f"{name} first launch returned {probe.returncode}")
    return binary, helpers


def invoke(binary, helpers, mode, *, stop_barrier=None, timeouts=None, on_forced_cleanup=None, force_unknown_order=False):
    if force_unknown_order and mode != "stale":
        raise ValueError("The continuation-order regression requires stale mode")
    if timeouts is None:
        timeouts = (180, 20) if mode in {"stale", "nested"} else (60, 20)
    target = "/bin/bash" if mode in {"nested", "lost-closed-shell-prompt", "lost-closed-shell-working", "lost-closed-full-screen"} else str(helpers["target"])
    environment = {"PATH": "/usr/bin:/bin"}
    if force_unknown_order:
        environment["REMOZIO_FIXTURE_STALE_UNKNOWN_ORDER"] = "1"
    trace_stale = mode == "stale" and (force_unknown_order or os.environ.get("GITHUB_ACTIONS") == "true")
    if trace_stale:
        environment["REMOZIO_CI_STALE_TRACE"] = "1"

    def report_stale_trace(errors):
        if trace_stale:
            for line in errors.decode(errors="replace").splitlines():
                if line.startswith("STALE_TRACE "):
                    print(line, file=sys.stderr, flush=True)

    if stop_barrier is not None:
        environment["REMOZIO_FIXTURE_STOP_BARRIER"] = str(stop_barrier)
    process = subprocess.Popen([str(binary), "authority", mode, str(helpers["supervisor"]), str(helpers["monitor"]),
                                str(helpers["child"]), target, str(helpers["target"])], cwd="/private/tmp",
                               env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        if stop_barrier is not None:
            deadline = time.monotonic() + 10
            while not stop_barrier.exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("The real frontend did not reach its owned stop barrier")
                time.sleep(0.001)
            if stop_barrier.read_bytes() != b"READY":
                raise RuntimeError("The owned stop barrier has the wrong content")
            process.send_signal(signal.SIGSTOP)
        output, errors = process.communicate(timeout=timeouts[0])
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        # The authority remains alive to supervise cancellation and reap the actual monitor and target.
        process.send_signal(signal.SIGTERM)
        try:
            _, errors = process.communicate(timeout=timeouts[1])
        except subprocess.TimeoutExpired as failure:
            report_stale_trace(failure.stderr or b"")
            raise
        report_stale_trace(errors)
        raise
    finally:
        try:
            if process.poll() is None:
                if sys.platform == "darwin":
                    retired = retire_owned_tree(process)
                    if on_forced_cleanup is not None:
                        on_forced_cleanup(retired)
                else:
                    # The portable single-process regression owns this private group.
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
        finally:
            # Independent native owners observe channel loss and retire their own children.
            process.stdout.close()
            process.stderr.close()
    if process.returncode:
        raise RuntimeError(f"Live frontend {mode} returned {process.returncode}: {errors.decode(errors='replace')}")
    try:
        return validate_observations(output, mode, force_unknown_order=force_unknown_order)
    except (ValueError, TypeError, AttributeError, KeyError, RuntimeError):
        report_stale_trace(errors)
        raise


def validate_observations(output, mode, *, force_unknown_order=False):
    observations = json.loads(output)
    if observations.get("nativeSupervisorStatus") != 13 << 8 or observations.get("oneOriginalAdmission") is not True:
        raise RuntimeError(f"Incomplete native result: {observations!r}")
    for field in ["separateAuthorityAndFrontend", "actualMonitorAndTargetReaped", "durableVerifiedOutcome"]:
        if observations.get(field) is not True:
            raise RuntimeError(f"Missing live ownership evidence: {field}")
    if mode in LOST_CALLERS:
        if observations.get("targetFinished") is not LOST_CALLERS[mode]:
            raise RuntimeError(f"Wrong result after the caller went away: {observations!r}")
        return observations
    frontend = observations["frontend"]
    if frontend.get("frontendCleanupCompleted") is not True:
        raise RuntimeError("Frontend cleanup was not verified")
    if mode == "nested":
        confirmed = (frontend["nestedPhase"] == 7 and frontend["nestedUnknownQueries"] == 1 and
                     frontend["freshRunningQueries"] == 1 and frontend["originalStopEvents"] == 0)
    elif mode == "stale":
        follow_ups = frontend["staleFollowUpQueries"]
        confirmed = (frontend["freshStoppedQueries"] == 0 and frontend["freshRunningQueries"] == 1 and
                     (1 if force_unknown_order else 0) <= follow_ups <= 3 and frontend["queryCount"] >= follow_ups + 1)
    else:
        confirmed = frontend["freshStoppedQueries"] >= 1
    if not confirmed or frontend["originalContinuations"] != (0 if mode == "nested" else 1):
        raise RuntimeError(f"Incomplete stop/continue evidence: {frontend!r}")
    return observations


def measure_forced_cleanup(binary, helpers):
    retired = []
    with tempfile.TemporaryDirectory(prefix="remozio-owned-timeout-") as directory:
        try:
            invoke(binary, helpers, "job", stop_barrier=Path(directory) / "stopped", timeouts=(0.1, 0.1),
                   on_forced_cleanup=retired.append)
        except subprocess.TimeoutExpired:
            pass
        else:
            raise RuntimeError("The stopped authority did not force the runner's second timeout")
    if retired != [{"trackedDescendants": 4, "observedExits": 4}]:
        raise RuntimeError(f"The actual helper topology did not retire: {retired!r}")
    return {"stoppedAuthority": True, "secondTimeoutExercised": True,
            "allFourDescendantExitsObserved": True, "ownedAuthorityReaped": True}


def source_files():
    files = [Path(__file__), ROOT / "scripts/macos_fixture_cleanup.py",
             PACKAGE / "Sources/LiveCommandFixture/Main.swift", PACKAGE / "Sources/OwnedTTY/Supervisor.c",
             PACKAGE / "job-supervisor.c", PACKAGE / "live-monitor.c", PACKAGE / "live-child.c", PACKAGE / "live-target.c",
             ROOT / "macos/app/CommandMonitor/MonitorMain.c", ROOT / "macos/app/CommandChild/ChildMain.c",
             NATIVE / "CommandProcess.c", NATIVE / "CommandMonitor.c", NATIVE / "CommandMonitorProtocol.c",
             *(ROOT / "macos/core/Sources/RemozioCore" / name for name in ["CommandExecution.swift", "AuthorityJournal.swift",
               "CommandReceiveHost.swift", "CommandCallerReadiness.swift", "CommandFrontendMain.swift", "CommandFrontendRelay.swift"])]
    files += [PACKAGE / "Package.swift", ROOT / "macos/core/Package.swift", ROOT / "protocol/swift/Package.swift",
              *PACKAGE.glob("Sources/OwnedTTY/*.c"), *PACKAGE.glob("Sources/OwnedTTY/include/*.h"),
              *(path for path in NATIVE.rglob("*") if path.is_file() and path.suffix in {".c", ".h", ".m", ".mm", ".cpp"}),
              *(ROOT / "macos/core/Sources").glob("*/module.modulemap"),
              *(ROOT / "macos/core/Sources/RemozioCore").glob("*.swift"),
              *(ROOT / "protocol/swift/Sources/RemozioProtocol").glob("*.swift"),
              ROOT / "host/shared-core/Package.swift", ROOT / "host/shared-core/Package.resolved",
              *(path for path in (ROOT / "host/shared-core/Sources").rglob("*") if path.is_file())]
    return sorted(set(files))


def main():
    if os.geteuid() == 0:
        raise RuntimeError("This experiment must run unprivileged")
    evidence_path = BUILD / "evidence.json"
    evidence_path.unlink(missing_ok=True)
    files = source_files()
    hashes = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    binary, helpers = build()
    if files != source_files():
        raise RuntimeError("The live frontend source set changed during compilation")
    for path in files:
        if hashlib.sha256(path.read_bytes()).hexdigest() != hashes[str(path.relative_to(ROOT))]:
            raise RuntimeError("A live frontend source changed during compilation")
    cases = {}
    for mode in ["job", "stale", "nested"]:
        observations = [invoke(binary, helpers, mode) for _ in range(TRIALS)]
        query_counts = []
        if mode == "stale":
            # The sequence race may require different probe counts. Retain the counts and compare semantic proof.
            for observation in observations:
                frontend = observation["frontend"]
                query_counts.append({key: frontend.pop(key) for key in ("queryCount", "staleFollowUpQueries")})
        if any(value != observations[0] for value in observations[1:]):
            raise RuntimeError(f"Live frontend observations changed between {mode} trials: {observations!r}")
        cases[mode] = {"trials": TRIALS, "allTrialsMatch": True, "observations": observations[0]}
        if query_counts:
            cases[mode]["queryCountsPerTrial"] = query_counts
    for mode in LOST_CALLERS:
        invoke(binary, helpers, mode)  # Fails unless the target finished or ended early as LOST_CALLERS says.
    stale_unknown_recovery = invoke(binary, helpers, "stale", force_unknown_order=True)
    forced_cleanup = measure_forced_cleanup(binary, helpers)
    if files != source_files():
        raise RuntimeError("The live frontend source set changed during measurement")
    for path in files:
        if hashlib.sha256(path.read_bytes()).hexdigest() != hashes[str(path.relative_to(ROOT))]:
            raise RuntimeError("A live frontend source changed during measurement")
    evidence = {"recordedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(), "runtime": platform.mac_ver()[0],
                "architecture": platform.machine(), "deploymentTarget": "arm64-apple-macosx26.0",
                "privilegedExecution": False, "biometricsTested": False, "bootstrapDiscoveryTested": False,
                "credentialOperations": "same-user fixture seams",
                "cases": cases, "sourceHashes": hashes}
    evidence["targetFinishedAfterLostCaller"] = LOST_CALLERS
    evidence["staleUnknownRecovery"] = stale_unknown_recovery
    evidence["forcedCleanup"] = forced_cleanup
    evidence_path.write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"Live frontend, authority and target passed. Evidence: {evidence_path}")


if __name__ == "__main__":
    main()
