#!/usr/bin/env python3
"""Prepare compatible Mac build caches; a restored cache never replaces a check."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import stat
import subprocess
import time


VERSION = 1
ROOT = Path(__file__).resolve().parents[1]
# Each scope matches one CI job's part of scripts/check.sh. The Mac build job saves `mac`: the app, macos/core and
# the release-signing experiment that inspects the app; the Mac core tests job restores it. The Mac experiments job
# saves `experiments`: every other Mac package. A path has one saving job, except approval-flow, which interop
# also builds.
EXPERIMENT_PACKAGES = (
    'experiments/macos', 'experiments/key-custody', 'experiments/system-keychain', 'experiments/protected-bootstrap',
    'experiments/release-dependencies', 'experiments/release-copy', 'experiments/release-attributes',
    'experiments/sparkle-probe', 'experiments/sparkle-boundary', 'experiments/approval-flow',
    'experiments/command-frontend', 'experiments/authority-journal', 'experiments/installation-inventory',
    'protocol/swift', 'host/shared-core',
)
CACHE_PATHS = {
    'mac': ('macos/core/.build', '.build/release-signing', '.build/macos-app/DerivedData'),
    'experiments': tuple(f'{package}/.build' for package in EXPERIMENT_PACKAGES) + ('.build/packaging/DerivedData',),
    'interop': ('experiments/approval-flow/.build',),
}

# Exact audited Linux-only inputs, not a prefix/subtree exemption. Mac Python
# checks still import/test these runners, but their commands build no cached Mac
# product. Unknown new paths and unexpected file types/modes remain conservative.
# Re-audit if a Mac build starts consuming one; workflow/build-script changes
# continue to partition the compatibility identity.
# Exact scripts that cached Mac builds consume only as declared inputs of an Xcode
# shell phase in macos/app, or as Python loaded fresh on every run. They define
# no compiler command, so editing one keeps the compatibility identity. They stay
# in the content key, manifest, timestamp and save-stability checks: a changed
# script keeps its checkout timestamp, so Xcode's dependency analysis reruns the
# phase. tests/test_ci_build_cache.py requires each to remain a declared input.
#   generate-macos-release-manifest.py: "Generate Signed Release Metadata" phase
#     (dependency-analysed); run-macos-release-signing-experiment.py imports it.
#   cloudflared_artifact.py: the same phase loads it, an alwaysOutOfDate phase
#     runs it, and check-macos-app.py imports it.
XCODE_PHASE_INPUT_MODES = {
    'scripts/cloudflared_artifact.py': 0o644,
    'scripts/generate-macos-release-manifest.py': 0o644,
}

LINUX_ONLY_INPUT_MODES = {
    'experiments/linux-approval-command/Package.resolved': 0o644,
    'experiments/linux-approval-command/Package.swift': 0o644,
    'experiments/linux-approval-command/Sources/FixtureSQLite/module.modulemap': 0o644,
    'experiments/linux-approval-command/Sources/FixtureSQLite/shim.h': 0o644,
    'experiments/linux-approval-command/Sources/LinuxApprovalCommandFixture/OwnedCommand.swift': 0o644,
    'experiments/linux-approval-command/Sources/LinuxApprovalCommandFixture/main.swift': 0o644,
    'experiments/linux-approval-command/Sources/LinuxApprovalFixtureCore/FixtureProtocol.swift': 0o644,
    'experiments/linux-approval-command/Sources/LinuxApprovalFixtureCore/FixtureStore.swift': 0o644,
    'experiments/linux-caller-monitor/fixture.c': 0o644,
    'experiments/linux-caller-monitor/probe.py': 0o644,
    'experiments/linux-caller/probe.py': 0o644,
    'experiments/linux-composed-caller-command/Package.resolved': 0o644,
    'experiments/linux-composed-caller-command/Package.swift': 0o644,
    'experiments/linux-composed-caller-command/Sources/CComposedSupport/composed_support.c': 0o644,
    'experiments/linux-composed-caller-command/Sources/CComposedSupport/include/composed_support.h': 0o644,
    'experiments/linux-composed-caller-command/Sources/LinuxComposedCallerCommand/Channel.swift': 0o644,
    'experiments/linux-composed-caller-command/Sources/LinuxComposedCallerCommand/Owner.swift': 0o644,
    'experiments/linux-composed-caller-command/Sources/LinuxComposedCallerCommand/RetainedCaller.swift': 0o644,
    'experiments/linux-composed-caller-command/Sources/LinuxComposedCallerCommand/main.swift': 0o644,
    'experiments/linux-composed-caller-command/composed.py': 0o644,
    'experiments/linux-composed-caller-command/frontend.c': 0o644,
    'experiments/linux-monitor-confinement/probe.c': 0o644,
    'experiments/linux-monitor-confinement/profiles.in': 0o644,
    'experiments/linux-native-tpm-tls/Package.swift': 0o644,
    'experiments/linux-native-tpm-tls/README.md': 0o644,
    'experiments/linux-native-tpm-tls/Sources/CNativeTPMProbe/include/NativeTPMProbe.h': 0o644,
    'experiments/linux-native-tpm-tls/Sources/CNativeTPMProbe/native_probe.c': 0o644,
    'experiments/linux-native-tpm-tls/Sources/COpenSSL/module.modulemap': 0o644,
    'experiments/linux-native-tpm-tls/Sources/COpenSSL/shim.h': 0o644,
    'experiments/linux-native-tpm-tls/Sources/NativeTPMProbe/main.swift': 0o644,
    'experiments/linux-os-capture/Package.resolved': 0o644,
    'experiments/linux-os-capture/Package.swift': 0o644,
    'experiments/linux-os-capture/Sources/LinuxOSCaptureExperiment/main.swift': 0o644,
    'experiments/linux-os-capture/Sources/LinuxOSObservation/Observation.swift': 0o644,
    'experiments/linux-pairing-peer/Package.swift': 0o644,
    'experiments/linux-pairing-peer/README.md': 0o644,
    'experiments/linux-pairing-peer/Sources/COpenSSL/module.modulemap': 0o644,
    'experiments/linux-pairing-peer/Sources/COpenSSL/shim.h': 0o644,
    'experiments/linux-pairing-peer/Sources/CPairingTLS/include/PairingTLS.h': 0o644,
    'experiments/linux-pairing-peer/Sources/CPairingTLS/pairing_tls.c': 0o644,
    'experiments/linux-pairing-peer/Sources/CPairingTLSTestSupport/include/PairingTLSTestSupport.h': 0o644,
    'experiments/linux-pairing-peer/Sources/CPairingTLSTestSupport/test_support.c': 0o644,
    'experiments/linux-pairing-peer/Sources/LinuxPairAuthority/PairingAuthoritySession.swift': 0o644,
    'experiments/linux-pairing-peer/Sources/LinuxPairAuthority/PairingIdentity.swift': 0o644,
    'experiments/linux-pairing-peer/Sources/LinuxPairAuthority/TLSPairingStream.swift': 0o644,
    'experiments/linux-pairing-peer/Sources/remozio-linux-pair/main.swift': 0o644,
    'experiments/linux-pairing-peer/Sources/remozio-tls-suspend-probe/main.swift': 0o644,
    'experiments/linux-pairing-peer/Tests/LinuxPairAuthorityTests/PairingAuthoritySessionTests.swift': 0o644,
    'experiments/linux-pairing-peer/Tests/LinuxPairAuthorityTests/PairingIdentityTests.swift': 0o644,
    'experiments/linux-pairing-peer/Tests/LinuxPairingTLSTests/PairingTLSTests.swift': 0o644,
    'experiments/linux-placement-validator/README.md': 0o644,
    'experiments/linux-placement-validator/controls.c': 0o644,
    'experiments/linux-placement-validator/placement.c': 0o644,
    'experiments/linux-placement-validator/placement.h': 0o644,
    'experiments/linux-protected-launch/attacker.c': 0o644,
    'experiments/linux-protected-launch/frontend.c': 0o644,
    'experiments/linux-protected-launch/monitor.c': 0o644,
    'experiments/linux-single-owner/README.md': 0o644,
    'experiments/linux-single-owner/apparmor.in': 0o644,
    'experiments/linux-single-owner/authority/Package.resolved': 0o644,
    'experiments/linux-single-owner/authority/Package.swift': 0o644,
    'experiments/linux-single-owner/authority/Sources/CSingleOwnerAuthority/include/single_owner_authority.h': 0o644,
    'experiments/linux-single-owner/authority/Sources/CSingleOwnerAuthority/single_owner_authority.c': 0o644,
    'experiments/linux-single-owner/authority/Sources/LinuxSingleOwnerAuthority/main.swift': 0o644,
    'experiments/linux-single-owner/command2.c': 0o644,
    'experiments/linux-single-owner/fdshim.c': 0o644,
    'experiments/linux-single-owner/frontend.c': 0o644,
    'experiments/linux-single-owner/owner.c': 0o644,
    'experiments/linux-single-owner/probe.c': 0o644,
    'experiments/linux-storage-lease/README.md': 0o644,
    'experiments/linux-storage-lease/controls.c': 0o644,
    'experiments/linux-storage-lease/descriptor-walk.c': 0o644,
    'experiments/linux-storage-lease/descriptor-walk.h': 0o644,
    'experiments/linux-storage-lease/lease.c': 0o644,
    'experiments/linux-storage-lease/lease.h': 0o644,
    'experiments/linux-tpm-tls/README.md': 0o644,
    'experiments/linux-tpm-tls/check_hardware_adapter.py': 0o644,
    'scripts/check-linux-host.sh': 0o755,
    'scripts/check-linux-pairing-peer.sh': 0o755,
    'scripts/check-linux-protocol.sh': 0o755,
    'scripts/run-linux-approval-command-experiment.py': 0o644,
    'scripts/run-linux-caller-experiment.py': 0o644,
    'scripts/run-linux-caller-monitor-experiment.py': 0o755,
    'scripts/run-linux-composed-caller-command-experiment.py': 0o644,
    'scripts/run-linux-monitor-confinement-experiment.py': 0o755,
    'scripts/run-linux-native-tpm-tls-experiment.py': 0o644,
    'scripts/run-linux-os-capture-experiment.py': 0o755,
    'scripts/run-linux-placement-validator-experiment.py': 0o644,
    'scripts/run-linux-protected-launch-experiment.py': 0o755,
    'scripts/run-linux-single-owner-experiment.py': 0o755,
    'scripts/run-linux-single-owner-pr2-experiment.py': 0o755,
    'scripts/run-linux-storage-lease-experiment.py': 0o644,
    'scripts/run-linux-tpm-tls-experiment.py': 0o755,
}

# The phone sources (Kotlin, resources and Gradle files) and the push relay Worker (TypeScript). No cached Mac package,
# project or build script reads them, so adding or removing one cannot change what a Mac build discovers.
# tests/test_ci_build_cache.py fails when one starts to.
# They stay in the content key and the manifest, and only ordinary files qualify: a symlink or another mode stays
# conservative, and a package manifest or Xcode project here still partitions the compatibility identity.
NON_MAC_ROOTS = ('android', 'phone', 'push-relay')

# On main, a push whose Mac sources differ from the restored entry replaces that entry; otherwise every later run
# compiles the same change again. Only the `mac` scope: both generations exist until cache-cleanup deletes the old one,
# and the budget has room for one extra scope. These are the packages that the `mac` output roots compile.
REFRESH_ROOTS = ('macos/app', 'macos/core', 'host/shared-core', 'protocol/swift')
# A push that changes these also saves new Gradle downloads (2.3 GB) next to the old ones, so the Mac entry must wait.
# The same files are in the Gradle cache keys of .github/workflows/checks.yml.
GRADLE_KEY_FILES = ('gradle/wrapper/gradle-wrapper.properties', 'gradle/libs.versions.toml', 'gradle.properties')
# Measured in December 2026: 7.6 GB of `mac` outputs compress to 2.09 GB, and main's other entries hold 5.3 GB. At
# this limit an old and a new entry of 2.34 GB each still fit in 10 GB.
REFRESH_MAX_OUTPUT_BYTES = 8_500_000_000


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def tracked_paths(root):
    raw = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z'])
    return sorted(set(os.fsdecode(path) for path in raw.split(b'\0') if path))


def safe_path(root, name):
    path = PurePosixPath(name)
    if not name or path.is_absolute() or '..' in path.parts or str(path) != name:
        raise ValueError('invalid cache input path')
    candidate = root / name
    if candidate.parent.resolve() != root.resolve() and root.resolve() not in candidate.parent.resolve().parents:
        raise ValueError('cache input escapes workspace')
    return candidate


def capture_inputs(root):
    """Hash tracked input bytes and mode; preserve nanoseconds, never follow symlinks."""
    result = {}
    for name in tracked_paths(root):
        path = safe_path(root, name)
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            with path.open('rb') as stream:
                content_hash = hashlib.file_digest(stream, 'sha256').hexdigest()
            kind = 'file'
        elif stat.S_ISLNK(info.st_mode):
            content_hash = hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
            kind = 'symlink'
        else:
            raise ValueError('unsupported tracked cache input')
        result[name] = {'sha256': content_hash, 'mode': stat.S_IMODE(info.st_mode),
                        'kind': kind, 'mtime_ns': info.st_mtime_ns}
    return result


def content_inventory(inputs):
    return {name: {key: value for key, value in entry.items() if key != 'mtime_ns'}
            for name, entry in inputs.items()}


def linux_only_input(name, entry):
    return (name in LINUX_ONLY_INPUT_MODES and entry['kind'] == 'file'
            and entry['mode'] == LINUX_ONLY_INPUT_MODES[name])


def non_mac_input(name, entry):
    return (PurePosixPath(name).parts[0] in NON_MAC_ROOTS and len(PurePosixPath(name).parts) > 1
            and entry['kind'] == 'file' and entry['mode'] == 0o644)


def discovery_paths(inputs):
    # Top-level documentation Markdown is not discovered by the cached native
    # builds. Keep it in the full inventory/key and every other validation; only
    # adding/removing these ordinary files, the NON_MAC_ROOTS and the exact
    # audited Linux-only inputs is exempt from graph invalidation.
    # Classify old and new inventories separately so type/mode transitions stay
    # conservative. Markdown in package resources is still a build input.
    return {name for name, entry in inputs.items()
            if not linux_only_input(name, entry) and not non_mac_input(name, entry)
            and not (PurePosixPath(name).parts[0] == 'docs' and name.endswith('.md')
                    and entry['kind'] == 'file' and entry['mode'] & 0o7111 == 0)}


def package_source_file(name, entry):
    # SwiftPM lists a target's Sources/ and Tests/ directories each time it plans a
    # build, so adding, removing or renaming an ordinary Swift file there replans
    # without a clean build. scripts/check-swift-cache.py proves it with stages
    # that add, rename and remove one. Resource folders are copied as directories,
    # so they and every other path stay conservative. Xcode projects list their
    # files in project.pbxproj, which already partitions the compatibility identity.
    parts = PurePosixPath(name).parts
    return (entry['kind'] == 'file' and entry['mode'] & 0o7111 == 0 and name.endswith('.swift')
            and ('Sources' in parts[:-1] or 'Tests' in parts[:-1])
            and not {'Fixtures', 'Resources'} & set(parts[:-1]))


def restore_inputs(root, inputs):
    """Restore only identical regular files. Timestamp collisions require a cold build."""
    if type(inputs) is not dict:
        raise ValueError('invalid cache input inventory')
    for name, entry in inputs.items():
        safe_path(root, name)
        if (type(entry) is not dict or set(entry) != {'sha256', 'mode', 'kind', 'mtime_ns'}
                or type(entry['mtime_ns']) is not int or entry['mtime_ns'] < 0
                or type(entry['mode']) is not int or not 0 <= entry['mode'] <= 0o7777
                or entry['kind'] not in ('file', 'symlink')
                or type(entry['sha256']) is not str or len(entry['sha256']) != 64
                or any(c not in '0123456789abcdef' for c in entry['sha256'])):
            raise ValueError('invalid cached input metadata')
    current = capture_inputs(root)
    counts = {'restored': 0, 'changed': 0, 'missing': len(inputs.keys() - current.keys()),
              'requires_clean_build': False}
    # Changes to the file set can escape timestamp-based directory discovery,
    # except for ordinary Swift files in package Sources/ and Tests/ directories.
    added = discovery_paths(current) - discovery_paths(inputs)
    removed = discovery_paths(inputs) - discovery_paths(current)
    if (not all(package_source_file(name, current[name]) for name in added)
            or not all(package_source_file(name, inputs[name]) for name in removed)):
        counts['requires_clean_build'] = True
    for name, now in current.items():
        old = inputs.get(name)
        if old is None or content_inventory({'x': now}) != content_inventory({'x': old}):
            counts['changed'] += 1
            if old is not None and (now['mtime_ns'] == old['mtime_ns'] or now['kind'] != old['kind']):
                counts['requires_clean_build'] = True
            continue
        if now['kind'] == 'file':
            path = safe_path(root, name)
            os.utime(path, ns=(path.stat().st_atime_ns, old['mtime_ns']), follow_symlinks=False)
            counts['restored'] += 1
    return counts


def changed_names(old, new):
    old, new = content_inventory(old), content_inventory(new)
    return {name for name in old.keys() | new.keys() if old.get(name) != new.get(name)}


def refresh_decision(scope, event, changed, output_bytes):
    """Whether a run that restored a usable entry replaces it, and why. `changed` is None when that is unknown."""
    if scope != 'mac' or event != 'push' or changed is None or not any(
            name.startswith(tuple(f'{root}/' for root in REFRESH_ROOTS)) and not name.endswith('.md') for name in changed):
        return False, 'compatible-entry-restored'
    # The comparison is with the restored entry, not with the previous push: main's concurrency group can replace a
    # waiting run, so one run can carry the changes of several pushes.
    if any(name in GRADLE_KEY_FILES or name.endswith('.gradle.kts') for name in changed):
        return False, 'gradle-inputs-changed'
    if output_bytes > REFRESH_MAX_OUTPUT_BYTES:
        return False, 'outputs-over-refresh-limit'
    return True, 'mac-inputs-changed'


def xcode_phase_input(name, entry):
    return (name in XCODE_PHASE_INPUT_MODES and entry['kind'] == 'file'
            and entry['mode'] == XCODE_PHASE_INPUT_MODES[name])


def settings_input(name, entry):
    return (not linux_only_input(name, entry) and not xcode_phase_input(name, entry)
            and (name.startswith(('scripts/', '.github/workflows/'))
                 or Path(name).name in ('Package.swift', 'Package.resolved')
                 or '.xcodeproj/' in name or '.xcworkspace/' in name or name.endswith('.xcconfig')))


def settings_inventory(inputs):
    # Changed commands, package graphs, lockfiles, Xcode settings, or cache code
    # start a new compatibility namespace, including fallback restores.
    return content_inventory({name: entry for name, entry in inputs.items() if settings_input(name, entry)})


GIT_MODES = {'100644': ('file', 0o644), '100755': ('file', 0o755), '120000': ('symlink', 0o777)}


def tree_entries(root, revision):
    raw = subprocess.check_output(['git', '-C', str(root), 'ls-tree', '-r', '-z', '--full-tree', revision])
    result = {}
    for record in raw.split(b'\0'):
        if record:
            meta, name = record.split(b'\t', 1)
            mode, _, object_id = meta.decode().split(' ')
            result[os.fsdecode(name)] = (mode, object_id)
    return result


def settings_changed(root, base, head='HEAD'):
    """Whether a Mac job of the head commit may save a new generation: the settings half of every identity
    differs, or the file set changed in a way that forces a cold build.

    Runs on Linux: the toolchain half of the identity is known only on the Mac runner, so a runner image or Xcode
    change is not seen here. Any unknown git mode, or a base that cannot be read, counts as changed."""
    try:
        old, new = tree_entries(root, base), tree_entries(root, head)
    except (subprocess.CalledProcessError, OSError, ValueError):
        return True
    if any(mode not in GIT_MODES for mode, _ in (*old.values(), *new.values())):
        return True
    old_entries = {name: dict(zip(('kind', 'mode'), GIT_MODES[mode])) for name, (mode, _) in old.items()}
    new_entries = {name: dict(zip(('kind', 'mode'), GIT_MODES[mode])) for name, (mode, _) in new.items()}
    for name in old.keys() | new.keys():
        if old.get(name) != new.get(name) and any(
                settings_input(name, entries[name]) for entries in (old_entries, new_entries) if name in entries):
            return True
    # The same file-set rule as restore_inputs: such a change forces a cold build, and that run saves anew.
    added = discovery_paths(new_entries) - discovery_paths(old_entries)
    removed = discovery_paths(old_entries) - discovery_paths(new_entries)
    return (not all(package_source_file(name, new_entries[name]) for name in added)
            or not all(package_source_file(name, old_entries[name]) for name in removed))


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def compatibility(root, scope, inputs):
    if platform.system() != 'Darwin':
        raise RuntimeError('Mac cache keys must be measured on the Mac runner')
    return {'version': VERSION, 'scope': scope, 'workspace': str(root.resolve()),
            'architecture': platform.machine(), 'os_build': command('sw_vers', '-buildVersion'),
            'runner_image': {key: os.environ.get(key, '') for key in ('ImageOS', 'ImageVersion')},
            'developer_directory': command('xcode-select', '-p'),
            'xcode': command('xcodebuild', '-version'), 'swift': command('swift', '--version'),
            'clang': command('xcrun', 'clang', '--version'),
            'sdk_path': command('xcrun', '--sdk', 'macosx', '--show-sdk-path'),
            'sdk_version': command('xcrun', '--sdk', 'macosx', '--show-sdk-version'),
            'sdk_build': command('xcrun', '--sdk', 'macosx', '--show-sdk-build-version'),
            'environment': {key: os.environ.get(key, '') for key in (
                'DEVELOPER_DIR', 'SDKROOT', 'MACOSX_DEPLOYMENT_TARGET', 'SWIFT_EXEC',
                'CC', 'CXX', 'CFLAGS', 'CXXFLAGS', 'LDFLAGS', 'SWIFTFLAGS')},
            'settings': digest(settings_inventory(inputs)), 'paths': CACHE_PATHS[scope]}


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + '\n')


def outputs(path, values):
    if path is None:
        return
    with path.open('a') as stream:
        for key, value in values.items():
            stream.write(f'{key}<<REMOZIO_CACHE_OUTPUT\n{value}\nREMOZIO_CACHE_OUTPUT\n')


def clear_outputs(root, scope):
    # Only fixed compiler output roots; never use paths from a cache manifest.
    for name in CACHE_PATHS[scope]:
        path = safe_path(root, name)
        if path.is_symlink():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)


def run(args, root=ROOT):
    started = time.monotonic()
    if args.operation == 'settings-changed':
        changed = settings_changed(root, args.base)
        outputs(args.github_output, {'changed': str(changed).lower()})
        report = {'operation': 'settings-changed', 'base': args.base, 'changed': changed}
        print(json.dumps(report, sort_keys=True), flush=True)
        return report
    scope = args.scope
    context_path = root / f'.build/ci-cache-context/{scope}.json'
    manifest_path = root / f'.build/ci-cache/{scope}.json'
    if args.operation == 'key':
        inputs = capture_inputs(root)
        identity = digest(compatibility(root, scope, inputs))
        prefix = f'mac-build-v{VERSION}-{scope}-{identity}-'
        key = prefix + digest(content_inventory(inputs))
        write_json(context_path, {'identity': identity, 'inputs': inputs, 'key': key})
        outputs(args.github_output, {'key': key, 'restore-prefix': prefix,
            'paths': '\n'.join((*CACHE_PATHS[scope], str(manifest_path.relative_to(root))))})
        report = {'operation': 'key', 'scope': scope, 'key': key, 'input_count': len(inputs)}
    else:
        context = json.loads(context_path.read_text())
        if args.operation == 'restore':
            report = {'operation': 'restore', 'scope': scope, 'result': 'cold',
                      'cache_match': {'true': 'exact', 'false': 'compatible-prefix'}.get(
                          os.environ.get('REMOZIO_CACHE_HIT'), 'miss-or-unavailable')}
            try:
                manifest = json.loads(manifest_path.read_text())
                if manifest['version'] != VERSION or manifest['identity'] != context['identity']:
                    raise ValueError('incompatible cache manifest')
                counts = restore_inputs(root, manifest['inputs'])
                changed = sorted(changed_names(manifest['inputs'], context['inputs']))
                report.update(counts)
                report['result'] = 'cold-input-change' if counts['requires_clean_build'] else 'restored'
                context['changed_since_entry'] = changed
                if counts['requires_clean_build']:
                    clear_outputs(root, scope)
            except (OSError, ValueError, KeyError, TypeError, OverflowError):
                clear_outputs(root, scope)
                report['result'] = 'cold-missing-or-invalid-manifest'
            # The save step reads this to decide whether the entry needs a new generation.
            context['restore_result'] = report['result']
            write_json(context_path, context)
        else:
            inputs = capture_inputs(root)
            stable = content_inventory(inputs) == content_inventory(context['inputs'])
            if stable:
                write_json(manifest_path, {'version': VERSION, 'identity': context['identity'], 'inputs': inputs})
            output_bytes = sum(path.stat().st_size for name in CACHE_PATHS[scope]
                for path in (root / name).rglob('*') if path.is_file() and not path.is_symlink())
            # The content half of the key hashes every tracked file, so it changes on every commit. Saving each one
            # put a 4.3 GB Mac generation next to the old one and overflowed the 10 GB budget. The workflow's
            # cache-prepare job deletes the old generation when the settings identity changes. A restored entry of
            # the same compatibility identity already serves later runs (its manifest backdates only unchanged
            # inputs), so save only when no usable entry was restored (a new identity, a miss, an invalid manifest,
            # or a file-set change that forced a cold build), or when refresh_decision replaces a stale `mac` entry.
            if context.get('restore_result') != 'restored':
                save, reason = True, 'new-generation'
            else:
                save, reason = refresh_decision(scope, os.environ.get('GITHUB_EVENT_NAME'),
                                                context.get('changed_since_entry'), output_bytes)
            if not stable:
                save, reason = False, 'inputs-changed-during-checks'
            outputs(args.github_output, {'save': str(save).lower()})
            report = {'operation': 'save', 'scope': scope, 'saved_manifest': stable, 'save_entry': save,
                      'reason': reason, 'output_bytes': output_bytes}
    report['seconds'] = round(time.monotonic() - started, 3)
    print(json.dumps(report, sort_keys=True), flush=True)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with Path(os.environ['GITHUB_STEP_SUMMARY']).open('a') as stream:
            stream.write(f"\nBuild cache `{scope}` / `{args.operation}`: `{json.dumps(report, sort_keys=True)}`\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('key', 'restore', 'save', 'settings-changed'))
    parser.add_argument('--scope', choices=tuple(CACHE_PATHS))
    parser.add_argument('--base', help='settings-changed: the commit to compare HEAD with')
    parser.add_argument('--github-output', type=Path)
    args = parser.parse_args()
    if (args.operation == 'settings-changed') != (args.scope is None) or (args.operation == 'settings-changed') != bool(args.base):
        parser.error('settings-changed takes --base and no --scope; the other operations take --scope')
    run(args)


if __name__ == '__main__':
    main()
