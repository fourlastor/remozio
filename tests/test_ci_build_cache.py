import argparse
import ast
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location('ci_build_cache', Path(__file__).resolve().parents[1] / 'scripts/ci-build-cache.py')
CACHE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CACHE)

# Scripts that no cached Mac build runs: the phone and iOS builds, the Linux hosts, the push relay Worker, the Gradle
# wrapper check and the CI scripts that name every tree. Every other script is searched, so a new Mac script needs no entry here.
NOT_CACHED_MAC_SCRIPTS = re.compile(
    r'^scripts/(?:prepare-android-.*|build-ios-app\.sh|test-ios-app\.sh|(?:check|run)-linux-.*|check-push-relay\.sh|check-local\.sh|ci-pr-jobs\.py|'
    r'ci-build-cache\.py)$')


def names_non_mac_root(text):
    """Whether a path in the text has a component that is a root without Mac inputs, such as ../../android/app or "phone"."""
    roots = '|'.join(CACHE.NON_MAC_ROOTS)
    return re.search(rf'(?:^|[\s"\'=:(,/])(?:{roots})(?:/|$)|/(?:{roots})(?=$|["\'\s),;])', text, re.MULTILINE) is not None


def python_non_mac_paths(source):
    """String constants that can be a path into a root without Mac inputs. A mapping key or a compared value is not a path."""
    tree = ast.parse(source)
    ignored = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript):
            ignored.add(id(node.slice))
        elif isinstance(node, ast.Dict):
            ignored.update(id(key) for key in node.keys)
        elif isinstance(node, ast.Compare):
            ignored.update(id(value) for value in (node.left, *node.comparators))
    return [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and id(node) not in ignored and names_non_mac_root(node.value)]


class BuildCacheTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        self.source = self.root / 'source with spaces.swift'
        self.source.write_text('print(1)\n')
        self.track(self.source)
        os.utime(self.source, ns=(1_700_000_000_123456789,) * 2)

    def track(self, path):
        subprocess.run(['git', '-C', str(self.root), 'add', '--', str(path)], check=True)

    def operation(self, operation, scope='interop'):
        with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': ''}), contextlib.redirect_stdout(io.StringIO()):
            return CACHE.run(argparse.Namespace(operation=operation, scope=scope, github_output=None), root=self.root)

    def key(self):
        with patch.object(CACHE, 'compatibility', return_value={'toolchain': 'fixture', 'scope': 'interop'}):
            return self.operation('key')

    def output(self):
        output = self.root / 'experiments/approval-flow/.build/object.o'
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b'cached output')
        return output

    def test_unchanged_checkout_restores_exact_nanoseconds(self):
        captured = CACHE.capture_inputs(self.root)
        os.utime(self.source, ns=(1_800_000_000_987654321,) * 2)
        result = CACHE.restore_inputs(self.root, captured)
        self.assertEqual(self.source.stat().st_mtime_ns, 1_700_000_000_123456789)
        self.assertEqual(result['restored'], 1)
        self.assertFalse(result['requires_clean_build'])

    def test_same_size_changed_bytes_are_never_backdated(self):
        captured = CACHE.capture_inputs(self.root)
        self.source.write_text('print(2)\n')
        os.utime(self.source, ns=(1_800_000_000_987654321,) * 2)
        result = CACHE.restore_inputs(self.root, captured)
        self.assertEqual(self.source.stat().st_mtime_ns, 1_800_000_000_987654321)
        self.assertEqual(result['changed'], 1)
        self.assertEqual(result['restored'], 0)
        self.assertFalse(result['requires_clean_build'])

    def test_changed_bytes_at_old_timestamp_invalidate_outputs(self):
        self.key()
        output = self.output()
        self.operation('save')
        old_time = self.source.stat().st_mtime_ns
        self.source.write_text('print(2)\n')
        os.utime(self.source, ns=(old_time,) * 2)
        result = self.operation('restore')
        self.assertTrue(result['requires_clean_build'])
        self.assertFalse(output.exists())
        self.assertEqual(self.source.read_text(), 'print(2)\n')
        self.assertEqual(self.source.stat().st_mtime_ns, old_time)

    def test_mode_change_is_not_treated_as_identical(self):
        captured = CACHE.capture_inputs(self.root)
        self.source.chmod(0o755)
        result = CACHE.restore_inputs(self.root, captured)
        self.assertEqual(result['restored'], 0)
        self.assertTrue(result['requires_clean_build'])

    def test_added_removed_and_renamed_inputs_require_discovery(self):
        for change in ('added', 'removed', 'renamed'):
            with self.subTest(change=change):
                captured = CACHE.capture_inputs(self.root)
                other = self.root / 'other.swift'
                if change == 'added':
                    other.write_text('print(3)\n')
                    self.track(other)
                elif change == 'removed':
                    other.unlink()
                else:
                    self.source.rename(other)
                    self.track(other)
                self.assertTrue(CACHE.restore_inputs(self.root, captured)['requires_clean_build'])

    def test_package_swift_sources_can_be_added_removed_or_renamed_without_discovery(self):
        existing = self.root / 'pkg/Sources/Lib/Existing.swift'
        existing.parent.mkdir(parents=True)
        existing.write_text('let existing = 1\n')
        self.track(existing)
        for change in ('added-source', 'added-test', 'removed', 'renamed'):
            with self.subTest(change=change):
                captured = CACHE.capture_inputs(self.root)
                if change == 'added-source':
                    path = self.root / 'pkg/Sources/Lib/New.swift'
                elif change == 'added-test':
                    path = self.root / 'pkg/Tests/LibTests/NewTests.swift'
                if change.startswith('added'):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text('let added = 2\n')
                    self.track(path)
                elif change == 'removed':
                    subprocess.run(['git', '-C', str(self.root), 'rm', '-qf', '--', 'pkg/Sources/Lib/New.swift'], check=True)
                else:
                    subprocess.run(['git', '-C', str(self.root), 'mv', '--', 'pkg/Tests/LibTests/NewTests.swift',
                                    'pkg/Tests/LibTests/Renamed.swift'], check=True)
                result = CACHE.restore_inputs(self.root, captured)
                self.assertFalse(result['requires_clean_build'])
                self.assertEqual(self.source.stat().st_mtime_ns, captured['source with spaces.swift']['mtime_ns'])

    def test_other_package_file_set_changes_still_require_discovery(self):
        for name, mode in (('pkg/Sources/Lib/Fixtures/Sample.swift', 0o644), ('pkg/Tests/LibTests/Resources/Sample.swift', 0o644),
                           ('pkg/Sources/CLib/shim.c', 0o644), ('pkg/Sources/Lib/Data.json', 0o644),
                           ('pkg/Sources/Lib/Tool.swift', 0o755), ('pkg/Package.swift', 0o644), ('Sources.swift', 0o644)):
            for change in ('added', 'removed'):
                with self.subTest(name=name, change=change):
                    path = self.root / name
                    if change == 'removed':
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text('// input\n')
                        path.chmod(mode)
                        self.track(path)
                    captured = CACHE.capture_inputs(self.root)
                    if change == 'added':
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text('// input\n')
                        path.chmod(mode)
                        self.track(path)
                    else:
                        subprocess.run(['git', '-C', str(self.root), 'rm', '-qf', '--', name], check=True)
                    self.assertTrue(CACHE.restore_inputs(self.root, captured)['requires_clean_build'])
                    if change == 'added':
                        subprocess.run(['git', '-C', str(self.root), 'rm', '-qf', '--', name], check=True)

    def test_documentation_changes_retain_outputs_and_full_inventory(self):
        doc = self.root / 'docs/experiments/nested/report.md'
        doc.parent.mkdir(parents=True)
        for change in ('added', 'edited', 'renamed', 'removed'):
            with self.subTest(change=change):
                old_key = self.key()['key']
                output = self.output()
                self.operation('save')
                captured = CACHE.capture_inputs(self.root)
                if change == 'added':
                    doc.write_text('first report')
                    self.track(doc)
                elif change == 'edited':
                    doc.write_text('second report')
                    os.utime(doc, ns=(captured[str(doc.relative_to(self.root))]['mtime_ns'] + 1_000_000,) * 2)
                elif change == 'renamed':
                    renamed = doc.with_name('renamed.md')
                    doc.rename(renamed)
                    self.track(renamed)
                    doc = renamed
                else:
                    doc.unlink()
                # Full content keys still change, with compatible-prefix reuse.
                self.assertNotEqual(old_key, self.key()['key'])
                os.utime(self.source, ns=(1_800_000_000_987654321,) * 2)
                result = self.operation('restore')
                self.assertEqual(result['result'], 'restored')
                self.assertFalse(result['requires_clean_build'])
                self.assertEqual(result['changed'], int(change != 'removed'))
                self.assertEqual(result['missing'], int(change in ('renamed', 'removed')))
                self.assertEqual(output.read_bytes(), b'cached output')
                self.assertEqual(self.source.stat().st_mtime_ns, 1_700_000_000_123456789)
                self.assertTrue(self.operation('save')['saved_manifest'])
                manifest = json.loads((self.root / '.build/ci-cache/interop.json').read_text())
                self.assertEqual(CACHE.content_inventory(manifest['inputs']),
                                 CACHE.content_inventory(CACHE.capture_inputs(self.root)))

    def test_other_markdown_and_nonordinary_docs_still_require_discovery(self):
        cases = (
            ('README.md', 'file', 0o644),
            ('macos/core/Tests/CoreTests/Fixtures/report.md', 'file', 0o644),
            ('docs-copy/report.md', 'file', 0o644),
            ('docs/report.swift', 'file', 0o644),
            ('docs/report.json', 'file', 0o644),
            ('docs/report.md', 'symlink', None),
            ('docs/report.md', 'file', 0o755),
            ('docs/report.md', 'file', 0o4644),
        )
        for name, kind, mode in cases:
            with self.subTest(name=name, kind=kind, mode=mode):
                self.key()
                output = self.output()
                self.operation('save')
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if kind == 'symlink':
                    path.symlink_to(self.source)
                else:
                    path.write_text('input')
                    path.chmod(mode)
                self.track(path)
                result = self.operation('restore')
                self.assertTrue(result['requires_clean_build'])
                self.assertFalse(output.exists())
                path.unlink()

    def test_documentation_kind_and_mode_transitions_require_cold_build(self):
        doc = self.root / 'docs/report.md'
        doc.parent.mkdir()
        for transition in ('executable', 'symlink'):
            for reverse in (False, True):
                with self.subTest(transition=transition, reverse=reverse):
                    def create(ordinary):
                        if doc.exists() or doc.is_symlink():
                            doc.unlink()
                        if not ordinary and transition == 'symlink':
                            doc.symlink_to(self.source)
                        else:
                            doc.write_text('report')
                            doc.chmod(0o644 if ordinary else 0o755)
                    create(not reverse)
                    self.track(doc)
                    captured = CACHE.capture_inputs(self.root)
                    create(reverse)
                    old_mtime = captured['docs/report.md']['mtime_ns']
                    os.utime(doc, ns=(old_mtime + 1_000_000,) * 2, follow_symlinks=False)
                    self.assertTrue(CACHE.restore_inputs(self.root, captured)['requires_clean_build'])

    def test_documentation_does_not_hide_source_changes(self):
        doc = self.root / 'docs/report.md'
        doc.parent.mkdir()
        for source_change in ('ordinary-edit', 'timestamp-collision', 'addition'):
            with self.subTest(source_change=source_change):
                self.key()
                output = self.output()
                self.operation('save')
                captured = CACHE.capture_inputs(self.root)
                doc.write_text('report')
                self.track(doc)
                if source_change == 'addition':
                    added = self.root / 'added.swift'
                    added.write_text('print(4)')
                    self.track(added)
                else:
                    self.source.write_text('print(2)' if source_change == 'ordinary-edit' else 'print(3)')
                    old_mtime = captured['source with spaces.swift']['mtime_ns']
                    timestamp = old_mtime + 1_000_000 if source_change == 'ordinary-edit' else old_mtime
                    os.utime(self.source, ns=(timestamp,) * 2)
                result = self.operation('restore')
                self.assertEqual(result['changed'], 2)
                self.assertEqual(result['requires_clean_build'], source_change != 'ordinary-edit')
                self.assertEqual(output.exists(), source_change == 'ordinary-edit')
                if source_change != 'addition':
                    self.assertEqual(self.source.stat().st_mtime_ns, timestamp)
                doc.unlink()

    def test_documentation_timestamp_collision_still_invalidates_outputs(self):
        doc = self.root / 'docs/report.md'
        doc.parent.mkdir()
        doc.write_text('first')
        self.track(doc)
        self.key()
        output = self.output()
        self.operation('save')
        timestamp = doc.stat().st_mtime_ns
        doc.write_text('other')
        os.utime(doc, ns=(timestamp,) * 2)
        result = self.operation('restore')
        self.assertTrue(result['requires_clean_build'])
        self.assertFalse(output.exists())
        self.assertEqual(doc.read_text(), 'other')
        self.assertEqual(doc.stat().st_mtime_ns, timestamp)

    def test_documentation_mutation_during_build_prevents_cache_save(self):
        doc = self.root / 'docs/report.md'
        doc.parent.mkdir()
        doc.write_text('first')
        self.track(doc)
        self.key()
        doc.write_text('other')
        self.assertFalse(self.operation('save')['saved_manifest'])
        self.assertFalse((self.root / '.build/ci-cache/interop.json').exists())

    def test_symlink_does_not_modify_target_timestamp(self):
        target = self.root / 'outside-input.txt'
        target.write_text('private')
        timestamp = target.stat().st_mtime_ns
        link = self.root / 'link'
        link.symlink_to(target)
        self.track(link)
        captured = CACHE.capture_inputs(self.root)
        CACHE.restore_inputs(self.root, captured)
        self.assertEqual(target.stat().st_mtime_ns, timestamp)
        self.assertEqual(link.read_text(), 'private')

    def test_manifest_paths_cannot_escape_workspace(self):
        captured = CACHE.capture_inputs(self.root)
        entry = next(iter(captured.values()))
        for name in ('../outside.swift', '/tmp/outside.swift', 'x/../../outside.swift', './source.swift'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                CACHE.restore_inputs(self.root, {name: entry})

    def test_symlink_parent_cannot_redirect_restore(self):
        with tempfile.TemporaryDirectory() as outside:
            (self.root / 'redirect').symlink_to(outside, target_is_directory=True)
            entry = next(iter(CACHE.capture_inputs(self.root).values()))
            with self.assertRaises(ValueError):
                CACHE.restore_inputs(self.root, {'redirect/source.swift': entry})

    def test_invalid_manifest_discards_only_fixed_build_roots(self):
        self.key()
        output = self.output()
        unrelated = self.root / '.build/experiment-evidence.json'
        unrelated.write_text('keep')
        manifest = self.root / '.build/ci-cache/interop.json'
        manifest.parent.mkdir(parents=True, exist_ok=True)
        for contents in ('{', json.dumps({'version': 999, 'identity': 'wrong', 'inputs': {}})):
            with self.subTest(contents=contents):
                self.output()
                manifest.write_text(contents)
                result = self.operation('restore')
                self.assertEqual(result['result'], 'cold-missing-or-invalid-manifest')
                self.assertFalse(output.exists())
                self.assertEqual(unrelated.read_text(), 'keep')

    def test_input_mutation_during_build_prevents_cache_save(self):
        self.key()
        self.source.write_text('print(2)\n')
        result = self.operation('save')
        self.assertFalse(result['saved_manifest'])
        self.assertFalse((self.root / '.build/ci-cache/interop.json').exists())

    def test_configuration_changes_partition_fallback_keys(self):
        inputs = CACHE.capture_inputs(self.root)
        baseline = CACHE.digest(CACHE.settings_inventory(inputs))
        package = self.root / 'Package.resolved'
        package.write_text('{"pins": []}')
        self.track(package)
        updated = CACHE.capture_inputs(self.root)
        self.assertNotEqual(baseline, CACHE.digest(CACHE.settings_inventory(updated)))
        self.source.write_text('print(2)\n')
        self.assertEqual(CACHE.settings_inventory(updated), CACHE.settings_inventory(CACHE.capture_inputs(self.root)))

    def test_known_linux_add_edit_remove_preserve_outputs_and_exact_inventory(self):
        for name, mode in CACHE.LINUX_ONLY_INPUT_MODES.items():
            with self.subTest(name=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                for change in ('add', 'edit', 'remove'):
                    old_key = self.key()['key']
                    baseline_settings = CACHE.settings_inventory(CACHE.capture_inputs(self.root))
                    output = self.output()
                    self.operation('save')
                    captured = CACHE.capture_inputs(self.root)
                    if change != 'remove':
                        path.write_text('first input' if change == 'add' else 'other input')
                        path.chmod(mode)
                        if change == 'edit':
                            stamp = captured[name]['mtime_ns'] + 1_000_000
                            os.utime(path, ns=(stamp,) * 2)
                        self.track(path)
                    else:
                        path.unlink()
                    current = CACHE.capture_inputs(self.root)
                    self.assertEqual(name in current, change != 'remove')
                    self.assertEqual(baseline_settings, CACHE.settings_inventory(current))
                    self.assertNotEqual(old_key, self.key()['key'])
                    result = self.operation('restore')
                    self.assertEqual(result['result'], 'restored')
                    self.assertFalse(result['requires_clean_build'])
                    self.assertEqual(output.read_bytes(), b'cached output')
                    self.assertEqual(self.source.stat().st_mtime_ns, 1_700_000_000_123456789)
                    if change == 'edit':
                        self.assertEqual(path.stat().st_mtime_ns, stamp)
                    self.assertTrue(self.operation('save')['saved_manifest'])
                    manifest = json.loads((self.root / '.build/ci-cache/interop.json').read_text())
                    self.assertEqual(CACHE.content_inventory(manifest['inputs']), CACHE.content_inventory(current))

    def test_known_linux_rename_to_known_path_preserves_outputs(self):
        old = self.root / 'scripts/check-linux-host.sh'
        new = self.root / 'scripts/check-linux-protocol.sh'
        old.parent.mkdir()
        old.write_text('fixture input'); old.chmod(0o755); self.track(old)
        captured = CACHE.capture_inputs(self.root)
        old.rename(new); self.track(new)
        current = CACHE.capture_inputs(self.root)
        self.assertEqual(CACHE.settings_inventory(captured), CACHE.settings_inventory(current))
        result = CACHE.restore_inputs(self.root, captured)
        self.assertFalse(result['requires_clean_build'])
        self.assertEqual((result['changed'], result['missing']), (1, 1))

    def test_phone_and_push_relay_sources_can_be_added_and_removed_without_discovery(self):
        for name in ('android/app/src/main/kotlin/New.kt', 'android/app/src/main/res/drawable/ic_new.xml', 'phone/ui/src/New.kt',
                     'push-relay/src/new.ts', 'push-relay/NEW.md'):
            with self.subTest(name=name):
                path = self.root / name
                for change in ('add', 'remove'):
                    old_key = self.key()['key']
                    output = self.output()
                    self.operation('save')
                    before = CACHE.capture_inputs(self.root)
                    if change == 'add':
                        self.add(name)
                    else:
                        path.unlink()
                    self.assertEqual(CACHE.settings_inventory(before), CACHE.settings_inventory(CACHE.capture_inputs(self.root)))
                    self.assertNotEqual(old_key, self.key()['key'])
                    self.assertEqual(self.operation('restore')['result'], 'restored')
                    self.assertEqual(output.read_bytes(), b'cached output')

    def test_unusual_or_lookalike_phone_paths_stay_conservative(self):
        def symlink(name):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(self.source)
            self.track(path)
        cases = (('an executable', lambda: self.add('android/tool.kt', mode=0o755)),
                 ('an unusual mode', lambda: self.add('android/group.kt', mode=0o664)),
                 ('a symlink', lambda: symlink('phone/link.kt')),
                 ('a file named like a root', lambda: self.add('phone')),
                 ('a lookalike root', lambda: self.add('android-tools/New.kt')),
                 ('a push relay executable', lambda: self.add('push-relay/tool.ts', mode=0o755)),
                 ('a push relay lookalike', lambda: self.add('push-relay-tools/new.ts')),
                 ('a nested directory', lambda: self.add('experiments/android/New.kt')))
        for label, change in cases:
            with self.subTest(label):
                if label == 'a file named like a root':
                    (self.root / 'phone/link.kt').unlink()
                    (self.root / 'phone').rmdir()
                captured = CACHE.capture_inputs(self.root)
                change()
                self.assertTrue(CACHE.restore_inputs(self.root, captured)['requires_clean_build'])

    def test_a_phone_file_that_becomes_a_symlink_stays_conservative(self):
        self.add('android/New.kt')
        captured = CACHE.capture_inputs(self.root)
        path = self.root / 'android/New.kt'
        path.unlink()
        path.symlink_to(self.source)
        self.track(path)
        self.assertTrue(CACHE.restore_inputs(self.root, captured)['requires_clean_build'])

    def test_a_package_or_project_in_a_phone_root_changes_the_identity(self):
        for name in ('android/Package.swift', 'phone/App.xcodeproj/project.pbxproj', 'phone/Base.xcconfig', 'push-relay/Package.swift'):
            with self.subTest(name=name):
                before = CACHE.settings_inventory(CACHE.capture_inputs(self.root))
                self.add(name)
                self.assertNotEqual(before, CACHE.settings_inventory(CACHE.capture_inputs(self.root)))

    @unittest.skipUnless((CACHE.ROOT / '.git').exists(), 'needs the repository checkout')
    def test_no_cached_mac_build_reads_the_roots_without_mac_inputs(self):
        searched = 0
        for name in CACHE.tracked_paths(CACHE.ROOT):
            path = CACHE.ROOT / name
            if name.startswith('scripts/'):
                if NOT_CACHED_MAC_SCRIPTS.match(name):
                    continue
            elif name.startswith(('ios/', 'tests/', '.agents/', *(f'{root}/' for root in CACHE.NON_MAC_ROOTS))) or not (
                    Path(name).name == 'Package.swift' or name.endswith(('.xcconfig', '.py', '.sh'))
                    or '.xcodeproj/' in name or '.xcworkspace/' in name):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            searched += 1
            with self.subTest(name=name):
                text = path.read_text()
                self.assertFalse(python_non_mac_paths(text) if name.endswith('.py') else names_non_mac_root(text),
                                 f'{name} reads a root without Mac inputs, so scripts/ci-build-cache.py must not ignore its file set')
        self.assertGreater(searched, 40)
        # A tracked symlink into a root without Mac inputs would let a package read it without naming it.
        for name in CACHE.tracked_paths(CACHE.ROOT):
            path = CACHE.ROOT / name
            if path.is_symlink() and not name.startswith(('ios/', *(f'{root}/' for root in CACHE.NON_MAC_ROOTS))):
                self.assertFalse(names_non_mac_root(os.readlink(path)), name)

    def test_the_root_search_finds_paths_in_every_form(self):
        for source in ("ROOT / 'android'", "ROOT / 'phone' / 'ui'", "Path('android/app')", "os.path.join(ROOT, 'phone')",
                       "ROOT.joinpath('android')", "f'{ROOT}/android/app'", "f'{ROOT}/phone'", "run('swift', '../../phone/ui')",
                       "DIRS = ('macos', 'android')", "ROOT.glob('android/**/*.kt')", "x = {'path': 'android'}",
                       "ROOT / 'push-relay' / 'src'", "f'{ROOT}/push-relay'"):
            with self.subTest(source=source):
                self.assertTrue(python_non_mac_paths(source))
        for source in ("report['phone'].lower()", "{'phone': 1}", "role == 'phone'", "'phone.routing-frame'",
                       "':phone-core:test'", "'the phone checks'", "'android-37'", "'remozio-push-relay-v1'", "'https://push-relay.example.com'"):
            with self.subTest(source=source):
                self.assertFalse(python_non_mac_paths(source))
        for text in ('.package(path: "../../phone")', 'path = ../../android/app;', '"$(SRCROOT)/../../phone/ui"',
                     'cp -R android/app "$out"', 'cd "$ROOT/phone"', 'SEARCH = ../phone', 'cp push-relay/src/protocol.ts "$out"'):
            with self.subTest(text=text):
                self.assertTrue(names_non_mac_root(text))
        for text in ('.target(name: "phone-core")', './gradlew :android-app:lintDebug', 'path = phones/a;'):
            with self.subTest(text=text):
                self.assertFalse(names_non_mac_root(text))

    def test_unknown_linux_looking_paths_and_shared_inputs_stay_conservative(self):
        names = ('scripts/run-linux-new-experiment.py',
                 'experiments/linux-new/Package.swift',
                 'experiments/linux-native-tpm-tls/Package.resolved',
                 'experiments/linux-storage-lease/future.c',
                 'scripts/generate-linux-capture-fixtures.py')
        # A new Swift file in a package's Sources/ replans without a clean build wherever it lives; the Linux-only
        # exemption is not what admits it.
        sources = ('experiments/linux-native-tpm-tls/Sources/NativeTPMProbe/Unexpected.swift',
                   'protocol/swift/Sources/RemozioProtocol/LinuxCapture.swift',
                   'host/shared-core/Sources/RemozioHostCore/LinuxAdapter.swift')
        for name in names + sources:
            with self.subTest(name=name):
                captured = CACHE.capture_inputs(self.root)
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('new tracked input'); path.chmod(0o644); self.track(path)
                self.assertEqual(CACHE.restore_inputs(self.root, captured)['requires_clean_build'], name in names)
                self.assertNotIn(name, CACHE.LINUX_ONLY_INPUT_MODES)
                path.unlink()

    def test_mac_scripts_workflows_and_shared_manifests_partition_settings(self):
        names = ('scripts/check.sh', 'scripts/check-local.sh', 'scripts/ci-build-cache.py',
                 'scripts/check-swift-cache.py', 'scripts/build-approval-flow.py',
                 'scripts/generate-linux-capture-fixtures.py', '.github/workflows/checks.yml',
                 'host/shared-core/Package.swift', 'protocol/swift/Package.resolved',
                 'experiments/system-keychain/Package.swift', 'macos/core/Package.swift')
        for name in names:
            with self.subTest(name=name):
                before = CACHE.settings_inventory(CACHE.capture_inputs(self.root))
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('native build setting'); self.track(path)
                self.assertNotEqual(before, CACHE.settings_inventory(CACHE.capture_inputs(self.root)))
                path.unlink()

    def test_xcode_phase_input_scripts_keep_settings_but_stay_in_the_content_key(self):
        for name, mode in CACHE.XCODE_PHASE_INPUT_MODES.items():
            with self.subTest(name=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('first'); path.chmod(mode); self.track(path)
                before = CACHE.capture_inputs(self.root)
                path.write_text('second'); self.track(path)
                after = CACHE.capture_inputs(self.root)
                self.assertEqual(CACHE.settings_inventory(before), CACHE.settings_inventory(after))
                self.assertNotEqual(CACHE.content_inventory(before), CACHE.content_inventory(after))
                result = CACHE.restore_inputs(self.root, before)
                self.assertFalse(result['requires_clean_build'])
                self.assertEqual(result['changed'], 1)
                for other in (mode | 0o111, 'symlink'):
                    path.unlink()
                    if other == 'symlink':
                        path.symlink_to(self.source)
                    else:
                        path.write_text('second'); path.chmod(other)
                    self.track(path)
                    self.assertNotEqual(CACHE.settings_inventory(after), CACHE.settings_inventory(CACHE.capture_inputs(self.root)))
                path.unlink(); self.track(path)

    @unittest.skipUnless((CACHE.ROOT / '.git').exists(), 'needs the repository checkout')
    def test_xcode_phase_input_scripts_remain_declared_phase_inputs(self):
        # An exempt script that stopped being a declared phase input could change
        # cached output without a new compatibility identity; fail instead.
        result = subprocess.run(['git', 'ls-files', '-s', '--', *CACHE.XCODE_PHASE_INPUT_MODES],
                                cwd=CACHE.ROOT, check=True, capture_output=True, text=True)
        tracked = {line.split('\t', 1)[1]: int(line.split()[0], 8) & 0o7777 for line in result.stdout.splitlines()}
        self.assertEqual(tracked, CACHE.XCODE_PHASE_INPUT_MODES)
        project = (CACHE.ROOT / 'macos/app/Remozio.xcodeproj/project.pbxproj').read_text()
        phases = re.findall(r'isa = PBXShellScriptBuildPhase;.*?inputPaths = \((.*?)\);', project)
        for name in CACHE.XCODE_PHASE_INPUT_MODES:
            with self.subTest(name=name):
                self.assertTrue(any(f'"$(SRCROOT)/../../{name}"' in inputs for inputs in phases))

    def test_linux_old_new_kind_and_mode_classification_remains_conservative(self):
        names = ('scripts/check-linux-host.sh', 'experiments/linux-native-tpm-tls/Package.swift')
        for name in names:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            expected = CACHE.LINUX_ONLY_INPUT_MODES[name]
            for transition in ('mode', 'special-mode', 'symlink'):
                for reverse in (False, True):
                    with self.subTest(name=name, transition=transition, reverse=reverse):
                        def create(ordinary):
                            if path.exists() or path.is_symlink():
                                path.unlink()
                            if transition == 'symlink' and not ordinary:
                                path.symlink_to(self.source)
                            else:
                                path.write_text('same input')
                                mode = expected if ordinary else expected ^ 0o111 if transition == 'mode' else expected | 0o4000
                                path.chmod(mode)
                        create(not reverse); self.track(path)
                        captured = CACHE.capture_inputs(self.root)
                        create(reverse)
                        stamp = captured[name]['mtime_ns'] + 1_000_000
                        os.utime(path, ns=(stamp,) * 2, follow_symlinks=False)
                        self.assertTrue(CACHE.restore_inputs(self.root, captured)['requires_clean_build'])
            path.unlink()

    def test_linux_collision_still_invalidates_and_never_backdates(self):
        name = 'scripts/run-linux-storage-lease-experiment.py'
        path = self.root / name
        path.parent.mkdir()
        path.write_text('first'); path.chmod(CACHE.LINUX_ONLY_INPUT_MODES[name]); self.track(path)
        self.key(); output = self.output(); self.operation('save')
        stamp = path.stat().st_mtime_ns
        path.write_text('other'); os.utime(path, ns=(stamp,) * 2)
        result = self.operation('restore')
        self.assertTrue(result['requires_clean_build'])
        self.assertFalse(output.exists())
        self.assertEqual(path.read_text(), 'other')
        self.assertEqual(path.stat().st_mtime_ns, stamp)

    @unittest.skipUnless((CACHE.ROOT / '.git').exists(), 'needs the repository checkout')
    def test_linux_only_table_matches_tracked_files_and_modes(self):
        # A moved or deleted entry would silently narrow the exemption; fail instead.
        result = subprocess.run(['git', 'ls-files', '-s', '--', *CACHE.LINUX_ONLY_INPUT_MODES],
                                cwd=CACHE.ROOT, capture_output=True, text=True, check=True)
        tracked = {name: int(mode, 8) & 0o7777
                   for mode, _, _, name in (line.split(None, 3) for line in result.stdout.splitlines())}
        self.assertEqual(tracked, CACHE.LINUX_ONLY_INPUT_MODES)

    def test_linux_input_mutation_during_validation_prevents_save(self):
        path = self.root / 'experiments/linux-approval-command/Package.swift'
        path.parent.mkdir(parents=True)
        path.write_text('first'); path.chmod(0o644); self.track(path)
        self.key(); path.write_text('other')
        self.assertFalse(self.operation('save')['saved_manifest'])
        self.assertFalse((self.root / '.build/ci-cache/interop.json').exists())

    def test_linux_change_does_not_hide_shared_source_change(self):
        path = self.root / 'scripts/check-linux-host.sh'
        path.parent.mkdir(); path.write_text('first'); path.chmod(0o755); self.track(path)
        captured = CACHE.capture_inputs(self.root)
        path.write_text('other')
        os.utime(path, ns=(captured['scripts/check-linux-host.sh']['mtime_ns'] + 1_000_000,) * 2)
        stamp = captured['source with spaces.swift']['mtime_ns']
        self.source.write_text('print(2)\n'); os.utime(self.source, ns=(stamp,) * 2)
        self.assertTrue(CACHE.restore_inputs(self.root, captured)['requires_clean_build'])
        self.assertEqual(self.source.read_text(), 'print(2)\n')
        self.assertEqual(self.source.stat().st_mtime_ns, stamp)

    def test_a_restored_compatible_entry_is_not_saved_again(self):
        self.key()
        self.output()
        first = self.operation('save')
        self.assertTrue(first['save_entry'])
        self.assertEqual(first['reason'], 'new-generation')
        # A later commit changes a source file: the content key differs, but the identity does not.
        self.source.write_text('print(2)\n')
        self.key()
        self.assertEqual(self.operation('restore')['result'], 'restored')
        second = self.operation('save')
        self.assertTrue(second['saved_manifest'])
        self.assertFalse(second['save_entry'])
        self.assertEqual(second['reason'], 'compatible-entry-restored')

    def refresh(self, changed, scope='mac', event='push', output_bytes=1):
        return CACHE.refresh_decision(scope, event, changed, output_bytes)

    def test_only_a_push_with_changed_mac_sources_replaces_a_usable_entry(self):
        for root in CACHE.REFRESH_ROOTS:
            self.assertEqual(self.refresh([f'{root}/Sources/A.swift']), (True, 'mac-inputs-changed'))
        source = ['macos/core/Sources/A.swift']
        kept = (False, 'compatible-entry-restored')
        for changed in ([], None, ['android/A.kt'], ['macos/core/note.md'], ['macos/ui-adapters/A.swift'], ['macos/core2/A.swift']):
            with self.subTest(changed=changed):
                self.assertEqual(self.refresh(changed), kept)
        # The nightly run is outside main's push concurrency group: both could save at the same time.
        for event in ('schedule', 'pull_request', 'workflow_dispatch', None):
            self.assertEqual(self.refresh(source, event=event), kept)
        for scope in ('experiments', 'interop'):
            self.assertEqual(self.refresh(source, scope=scope), kept)

    def test_a_refresh_waits_when_the_budget_has_no_room_for_two_generations(self):
        source = 'macos/core/Sources/A.swift'
        for name in (*CACHE.GRADLE_KEY_FILES, 'phone/ui/build.gradle.kts', 'settings.gradle.kts'):
            self.assertEqual(self.refresh([source, name]), (False, 'gradle-inputs-changed'))
        limit = CACHE.REFRESH_MAX_OUTPUT_BYTES
        self.assertEqual(self.refresh([source], output_bytes=limit), (True, 'mac-inputs-changed'))
        self.assertEqual(self.refresh([source], output_bytes=limit + 1), (False, 'outputs-over-refresh-limit'))
        # Sizes measured on 27 December 2026: 2,084,880,122 bytes compressed from 7,593,707,839; the other main entries
        # hold 5.29 GB. An old and a new entry at the limit stay under 10 GB with them.
        self.assertLess(5_290_000_000 + 2 * limit * 2_084_880_122 / 7_593_707_839, 10_000_000_000)

    @unittest.skipUnless((CACHE.ROOT / '.git').exists(), 'needs the repository checkout')
    def test_the_refresh_constants_match_the_packages_and_the_workflow(self):
        roots = {Path(root) for root in CACHE.REFRESH_ROOTS}
        for root in roots:
            for dependency in re.findall(r'\.package\(path: "([^"]+)"', (CACHE.ROOT / root / 'Package.swift').read_text()):
                self.assertIn(Path(os.path.normpath(root / dependency)), roots)
        workflow = (CACHE.ROOT / '.github/workflows/checks.yml').read_text()
        keys = set(re.findall(r'gradle-downloads-v1-.*hashFiles\((.*?)\)', workflow))
        self.assertEqual(keys, {', '.join(f"'{name}'" for name in (
            CACHE.GRADLE_KEY_FILES[0], *CACHE.GRADLE_KEY_FILES[1:], '**/*.gradle.kts'))})

    def test_a_push_saves_a_refreshed_entry_and_the_next_one_keeps_it(self):
        self.add('macos/core/Sources/A.swift')

        def key():
            with patch.object(CACHE, 'compatibility', return_value={'scope': 'mac'}):
                self.operation('key', scope='mac')

        with patch.dict(os.environ, {'GITHUB_EVENT_NAME': 'push'}):
            key()
            self.assertEqual(self.operation('save', scope='mac')['reason'], 'new-generation')
            self.add('macos/core/Sources/A.swift', 'changed')
            key()
            self.assertEqual(self.operation('restore', scope='mac')['result'], 'restored')
            refreshed = self.operation('save', scope='mac')
            self.assertEqual((refreshed['save_entry'], refreshed['reason']), (True, 'mac-inputs-changed'))
            self.add('android/New.kt')
            key()
            self.assertEqual(self.operation('restore', scope='mac')['result'], 'restored')
            kept = self.operation('save', scope='mac')
            self.assertEqual((kept['save_entry'], kept['reason']), (False, 'compatible-entry-restored'))

    def test_a_miss_invalid_manifest_or_cold_rebuild_saves_a_new_generation(self):
        manifest = self.root / '.build/ci-cache/interop.json'
        self.key()
        self.assertEqual(self.operation('restore')['result'], 'cold-missing-or-invalid-manifest')
        self.assertTrue(self.operation('save')['save_entry'])
        # A file-set change outside package sources forces a cold build, so the restored entry is no use.
        added = self.root / 'config.json'
        added.write_text('{}')
        self.track(added)
        self.key()
        self.assertEqual(self.operation('restore')['result'], 'cold-input-change')
        self.assertTrue(self.operation('save')['save_entry'])
        manifest.write_text('{')
        self.key()
        self.operation('restore')
        self.assertTrue(self.operation('save')['save_entry'])

    def test_a_save_without_a_recorded_restore_saves_and_mutation_never_saves(self):
        self.key()
        self.assertTrue(self.operation('save')['save_entry'])
        self.key()
        self.operation('restore')
        self.source.write_text('print(3)\n')
        result = self.operation('save')
        self.assertFalse(result['save_entry'])
        self.assertEqual(result['reason'], 'inputs-changed-during-checks')

    def commit(self):
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q',
                        '--allow-empty', '-m', 'c'], check=True)
        return subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'], text=True).strip()

    def add(self, name, text='x', mode=0o644):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)
        self.track(path)

    def test_settings_changed_follows_the_identity_and_the_cold_file_set_rule(self):
        self.add('scripts/cloudflared_artifact.py', 'first')
        base = self.commit()
        self.assertFalse(CACHE.settings_changed(self.root, base))
        cases = (
            ('a source edit keeps the generation', lambda: self.source.write_text('print(9)\n'), False),
            ('a new Swift file in Sources replans without a cold build',
             lambda: self.add('pkg/Sources/Lib/New.swift'), False),
            ('a new phone source is exempt', lambda: self.add('android/app/New.kt'), False),
            ('top-level docs Markdown is exempt', lambda: self.add('docs/note.md'), False),
            ('an audited Linux-only script is exempt', lambda: self.add('scripts/check-linux-host.sh', mode=0o755), False),
            ('an Xcode phase input script edit keeps the identity',
             lambda: self.add('scripts/cloudflared_artifact.py', 'second'), False),
            ('a script edit changes the identity', lambda: self.add('scripts/build.py'), True),
            ('a workflow edit changes the identity', lambda: self.add('.github/workflows/checks.yml'), True),
            ('a package manifest changes the identity', lambda: self.add('pkg/Package.swift'), True),
            ('an xcconfig changes the identity', lambda: self.add('app/Base.xcconfig'), True),
            ('another new file forces a cold build', lambda: self.add('tests/test_new.py'), True),
            ('a mode change of a Linux-only script is conservative',
             lambda: self.add('scripts/check-linux-host.sh', mode=0o644), True),
        )
        for label, change, expected in cases:
            with self.subTest(label):
                before = self.commit()
                change()
                self.track(self.source)
                self.commit()
                self.assertEqual(CACHE.settings_changed(self.root, before), expected)
        self.assertTrue(CACHE.settings_changed(self.root, '0' * 40))

    def test_settings_changed_writes_its_output(self):
        base = self.commit()
        self.add('scripts/build.py')
        self.commit()
        github_output = self.root / 'github-output'
        with contextlib.redirect_stdout(io.StringIO()):
            CACHE.run(argparse.Namespace(operation='settings-changed', base=base, github_output=github_output),
                      root=self.root)
        self.assertEqual(github_output.read_text(), 'changed<<REMOZIO_CACHE_OUTPUT\ntrue\nREMOZIO_CACHE_OUTPUT\n')

    def test_system_keychain_output_root_is_cached_only_for_experiments(self):
        name = 'experiments/system-keychain/.build'
        self.assertIn(name, CACHE.CACHE_PATHS['experiments'])
        self.assertNotIn(name, CACHE.CACHE_PATHS['mac'])
        self.assertNotIn(name, CACHE.CACHE_PATHS['interop'])
        path = self.root / name / 'object.o'
        path.parent.mkdir(parents=True); path.write_bytes(b'cached native output')
        CACHE.clear_outputs(self.root, 'interop'); self.assertTrue(path.exists())
        CACHE.clear_outputs(self.root, 'mac'); self.assertTrue(path.exists())
        CACHE.clear_outputs(self.root, 'experiments'); self.assertFalse(path.exists())

    def test_the_mac_jobs_save_disjoint_output_roots(self):
        mac, experiments = set(CACHE.CACHE_PATHS['mac']), set(CACHE.CACHE_PATHS['experiments'])
        self.assertEqual(mac & experiments, set())
        # The Mac build job inspects the app and macos/core; the Mac core tests job restores the same entry.
        self.assertEqual(mac, {'macos/core/.build', '.build/release-signing', '.build/macos-app/DerivedData'})
        self.assertIn('.build/packaging/DerivedData', experiments)
        self.assertEqual(set(CACHE.CACHE_PATHS['interop']), {'experiments/approval-flow/.build'})


if __name__ == '__main__':
    unittest.main()
