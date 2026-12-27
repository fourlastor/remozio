import importlib.util
import json
import os
import plistlib
from types import SimpleNamespace
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('release_signing', ROOT / 'scripts/run-macos-release-signing-experiment.py')
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


def set_installable_modes(app, executables):
    app.chmod(0o755)
    for path in app.rglob('*'):
        path.chmod(0o755 if path.is_dir() or path in executables else 0o644)


class ReleaseSigningSafetyTests(unittest.TestCase):
    def test_identity_and_trust_must_be_explicit_and_paired(self):
        for identity, team in [(None, 'ABCDEFGHIJ'), ('a' * 40, None), ('-', 'ABCDEFGHIJ'),
                               ('Spectre', 'ABCDEFGHIJ'), ('a' * 40, 'invalid')]:
            with self.assertRaises(ValueError): RUNNER.signing_options(identity, team)
        self.assertEqual(RUNNER.signing_options('a' * 40, 'ABCDEFGHIJ'), ('A' * 40, 'ABCDEFGHIJ'))
        self.assertEqual(RUNNER.signing_options(None, None), (None, None))

    def test_secure_timestamp_requires_an_explicit_identity_before_any_tools(self):
        with patch.object(RUNNER, 'run') as run:
            with self.assertRaises(ValueError): RUNNER.measure(Path('/unused'), secure_timestamp=True)
            run.assert_not_called()

    def test_aliases_and_special_files_are_rejected_before_any_subprocess(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / RUNNER.APP
            app.mkdir(parents=True)
            target = root / 'outside'
            target.write_bytes(b'original')
            link = app / 'helper'
            link.symlink_to(target)
            app.chmod(0o755)
            manifest = RUNNER.load_manifest()
            with patch.object(RUNNER, 'ROOT', root), patch.object(RUNNER, 'load_manifest', return_value=manifest), \
                 patch.object(RUNNER, 'run') as run:
                with self.assertRaises(ValueError): RUNNER.measure(Path('/unused'), identity='A' * 40, team='ABCDEFGHIJ')
                run.assert_not_called()
            self.assertEqual(target.read_bytes(), b'original')
            link.unlink()
            os.mkfifo(link)
            with patch.object(RUNNER, 'ROOT', root), patch.object(RUNNER, 'run') as run:
                with self.assertRaises(ValueError): RUNNER.measure(Path('/unused'))
                run.assert_not_called()

    def test_fingerprint_detects_content_and_mode_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary); child = app / 'helper'; child.write_bytes(b'one')
            before = RUNNER.fingerprint(app); child.write_bytes(b'two')
            self.assertNotEqual(before, RUNNER.fingerprint(app))
            before = RUNNER.fingerprint(app); child.chmod(0o700)
            self.assertNotEqual(before, RUNNER.fingerprint(app))

    def test_installable_modes_cover_root_resources_and_known_executables(self):
        manifest = RUNNER.load_manifest()
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary) / 'Remozio.app'
            relatives = [relative for _, _, relative, _, _ in manifest.COMPONENTS] + [manifest.CLOUDFLARED_PATH]
            executables = [app / relative for relative in relatives]
            for executable in executables:
                executable.parent.mkdir(parents=True, exist_ok=True)
                executable.touch()
            resource = app / 'Contents/Info.plist'
            resource.touch()
            set_installable_modes(app, executables)
            self.assertEqual(RUNNER.installable_fingerprint(app), RUNNER.fingerprint(app))
            for path, incorrect, expected in ((app, 0o700, 0o755), (app / 'Contents', 0o700, 0o755),
                                              (resource, 0o600, 0o644), (executables[0], 0o644, 0o755)):
                with self.subTest(path=path.name):
                    path.chmod(incorrect)
                    with self.assertRaisesRegex(ValueError, f'mode {incorrect:04o} .*Expected {expected:04o}.*'
                                                r'Remove \.build/macos-app/DerivedData/Build'):
                        RUNNER.installable_fingerprint(app)
                    path.chmod(expected)
            executables[0].unlink()
            with self.assertRaisesRegex(ValueError, 'missing executable Contents/MacOS/Remozio'):
                RUNNER.installable_fingerprint(app)

    def test_probe_failure_is_not_an_expected_rejection(self):
        for status, output, error in [(70, 'rejected\n', ''), (1, '', ''), (1, 'rejected\n', 'private diagnostic')]:
            with patch.object(RUNNER, 'run', return_value=subprocess.CompletedProcess([], status, output, error)):
                with self.assertRaises(RuntimeError): RUNNER.inspect('/probe', '/private', 'ABCDEFGHIJ', False)
        with patch.object(RUNNER, 'run', return_value=subprocess.CompletedProcess([], 1, 'rejected\n', '')):
            self.assertEqual(RUNNER.inspect('/probe', '/private', 'ABCDEFGHIJ', False), {'result': 'rejected'})

    def test_acceptance_requires_complete_public_reader_evidence(self):
        for evidence in [{}, [], {'result': 'accepted', 'components': 7, 'hashes': 6}]:
            with patch.object(RUNNER, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps(evidence), '')):
                with self.assertRaises(RuntimeError): RUNNER.inspect('/probe', '/private', 'ABCDEFGHIJ', True)

    def test_current_complete_inventory_passes_and_old_or_crossed_inventory_fails(self):
        roles = sorted(role for role, *_ in RUNNER.load_manifest().COMPONENTS)
        valid = {'result': 'accepted', 'components': len(roles), 'hashes': len(roles),
                 'roles': roles, 'absentRoles': [3, 7, 9, 10]}
        with patch.object(RUNNER, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps(valid), '')):
            self.assertEqual(RUNNER.inspect('/probe', '/private', 'ABCDEFGHIJ', True), valid)
        for changed in [dict(valid, components=7), dict(valid, hashes=7),
                        dict(valid, roles=roles[:-1] + [3]), dict(valid, roles=roles + [3]),
                        dict(valid, absentRoles=[8]), dict(valid, absentRoles=[3, 3]),
                        dict(valid, absentRoles=[True])]:
            with patch.object(RUNNER, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps(changed), '')):
                with self.assertRaises(RuntimeError): RUNNER.inspect('/probe', '/private', 'ABCDEFGHIJ', True)

    def test_tool_errors_do_not_expose_candidate_paths_or_diagnostics(self):
        with patch.object(RUNNER.subprocess, 'run', return_value=subprocess.CompletedProcess([], 2, '', 'private diagnostic')):
            with self.assertRaises(RuntimeError) as error: RUNNER.run(['/usr/bin/codesign', '/private/candidate'])
        self.assertEqual(str(error.exception), 'codesign failed with status 2')
        with patch.object(RUNNER.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['/private/candidate'], 30)):
            with self.assertRaises(RuntimeError) as error: RUNNER.run(['/usr/bin/codesign', '/private/candidate'])
        self.assertEqual(str(error.exception), 'codesign timed out; result unknown')

    def test_signing_failure_removes_owned_copies_and_preserves_the_original(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); app = root / RUNNER.APP
            helper = app / 'Contents/Helpers/child'; helper.parent.mkdir(parents=True)
            helper.write_bytes(b'original helper')
            connector = app / 'Contents/Helpers/connector'; connector.touch()
            (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({
                'CFBundleShortVersionString': '0.1.0', 'CFBundleVersion': '1'}))
            set_installable_modes(app, {helper, connector})
            before = RUNNER.fingerprint(app)
            owned = []; signed = []
            make_temporary = tempfile.TemporaryDirectory
            def directory(*arguments, **kwargs):
                result = make_temporary(*arguments, dir=root, **kwargs)
                owned.append(Path(result.name).resolve()); return result
            def command(arguments, **kwargs):
                if '--sign' in arguments:
                    signed.append(Path(arguments[-1]).resolve())
                    raise RuntimeError('disposable signing failure')
                return subprocess.CompletedProcess([], 0, '', 'Signature=adhoc\nTeamIdentifier=not set\n')
            manifest = SimpleNamespace(COMPONENTS=[(11, 'command-child',
                'Contents/Helpers/child', 'child', 'CommandChild')], CLOUDFLARED_PATH='Contents/Helpers/connector')
            with patch.object(RUNNER, 'ROOT', root), patch.object(RUNNER, 'run', side_effect=command), \
                 patch.object(RUNNER, 'inspect', return_value={'result': 'rejected'}), \
                 patch.object(RUNNER, 'load_manifest', return_value=manifest), \
                 patch.object(RUNNER.tempfile, 'TemporaryDirectory', side_effect=directory):
                with self.assertRaisesRegex(RuntimeError, 'disposable signing failure'):
                    RUNNER.measure(Path('/unused'), identity='A' * 40, team='ABCDEFGHIJ')
            self.assertEqual(len(signed), 1)
            self.assertTrue(signed[0].is_relative_to(owned[0]))
            self.assertTrue(all(not path.exists() for path in owned))
            self.assertEqual(RUNNER.fingerprint(app), before)

    def test_profileless_export_omits_identity_claims_and_keeps_the_foreign_identity_control(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); app = root / RUNNER.APP
            helper = app / 'Contents/Helpers/RemozioCommandChild'
            helper.parent.mkdir(parents=True); helper.write_bytes(b'owned helper')
            connector = app / 'Contents/Helpers/RemozioCloudflared'
            connector.write_bytes(b'ad-hoc connector')
            (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({
                'CFBundleShortVersionString': '0.1.0', 'CFBundleVersion': '1'}))
            set_installable_modes(app, {helper, connector})
            before = RUNNER.fingerprint(app)
            claims = []
            timestamp_options = []
            def command(arguments, **kwargs):
                if '--sign' in arguments:
                    timestamp_options.append([a for a in arguments if str(a).startswith('--timestamp')])
                if '--sign' in arguments and Path(arguments[-1]).is_dir():
                    path = Path(arguments[arguments.index('--entitlements') + 1])
                    claims.append((Path(arguments[-1]).name, plistlib.loads(path.read_bytes())))
                return subprocess.CompletedProcess([], 0, '', 'Signature=adhoc\nTeamIdentifier=not set\n')
            manifest = SimpleNamespace(COMPONENTS=[(11, 'command-child',
                'Contents/Helpers/RemozioCommandChild', 'RemozioCommandChild', 'CommandChild')],
                CLOUDFLARED_PATH='Contents/Helpers/RemozioCloudflared',
                CLOUDFLARED_PRODUCT='RemozioCloudflared',
                CLOUDFLARED_IDENTIFIER='dev.sebastiano.remozio.macos.cloudflared',
                generate=lambda _: {})
            def inspect(_probe, _bundle, _team, expected, *_):
                return {'result': 'accepted' if expected else 'rejected'}
            with patch.object(RUNNER, 'ROOT', root), patch.object(RUNNER, 'run', side_effect=command), \
                 patch.object(RUNNER, 'load_manifest', return_value=manifest), \
                 patch.object(RUNNER, 'inspect', side_effect=inspect):
                result = RUNNER.measure(Path('/unused'), identity='A' * 40, team='ABCDEFGHIJ', secure_timestamp=True)
            self.assertTrue(result['signingTimestampUsed'])
            self.assertTrue(timestamp_options)
            self.assertTrue(all(options == ['--timestamp'] for options in timestamp_options))
            self.assertEqual(claims, [('Remozio.app', {}), ('Extra.app', {}),
                ('WrongEntitlement.app', {'com.apple.application-identifier': 'ABCDEFGHIJ.dev.remozio.other',
                                         'com.apple.developer.team-identifier': 'ABCDEFGHIJ'})])
            self.assertEqual(result['cases']['foreignApplicationIdentifierEntitlement'], {'result': 'rejected'})
            self.assertFalse(result['appLaunched'])
            self.assertEqual(RUNNER.fingerprint(app), before)

    def test_developer_id_signs_cloudflared_before_generating_the_manifest(self):
        manifest = RUNNER.load_manifest()
        identity = 'A' * 40
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / RUNNER.APP
            helpers = [app / relative for _, _, relative, _, _ in manifest.COMPONENTS]
            for helper in helpers:
                helper.parent.mkdir(parents=True, exist_ok=True)
                helper.write_bytes(b'ad-hoc helper')
            connector = app / 'Contents/Helpers/RemozioCloudflared'
            connector.write_bytes(b'ad-hoc connector')
            (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({
                'CFBundleShortVersionString': '0.1.0', 'CFBundleVersion': '1'}))
            set_installable_modes(app, {*helpers, connector})
            connector_signs = []

            def command(arguments):
                executable = Path(arguments[-1])
                if '--sign' in arguments and executable.name == 'RemozioCloudflared':
                    self.assertNotEqual(executable, connector)
                    self.assertEqual(arguments[:-1], [
                        '/usr/bin/codesign', '--force', '--sign', identity, '--timestamp',
                        '--options', 'runtime', '--identifier', 'dev.sebastiano.remozio.macos.cloudflared'])
                    self.assertEqual(executable.read_bytes(), b'ad-hoc connector')
                    executable.write_bytes(b'developer-id connector')
                    connector_signs.append(executable)
                return subprocess.CompletedProcess([], 0, '', 'Signature=adhoc\nTeamIdentifier=not set\n')

            def generate(environment):
                self.assertEqual(len(connector_signs), 1)
                product = Path(environment['BUILT_PRODUCTS_DIR']) / 'RemozioCloudflared'
                self.assertEqual(product.read_bytes(), b'developer-id connector')
                return {}

            with patch.object(RUNNER, 'ROOT', root), patch.object(RUNNER, 'run', side_effect=command), \
                 patch.object(RUNNER, 'load_manifest', return_value=manifest), \
                 patch.object(manifest, 'generate', side_effect=generate) as generate_manifest, \
                 patch.object(RUNNER, 'inspect'):
                RUNNER.measure(Path('/unused'), identity=identity, team='ABCDEFGHIJ', secure_timestamp=True)
            generate_manifest.assert_called_once()
            self.assertEqual(connector.read_bytes(), b'ad-hoc connector')

    def test_rejected_probe_mutation_does_not_claim_the_original_was_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); app = root / RUNNER.APP; app.mkdir(parents=True)
            helper = app / 'helper'; helper.write_bytes(b'original')
            def inspect(*arguments):
                helper.write_bytes(b'changed')
                return {'result': 'rejected'}
            display = subprocess.CompletedProcess([], 0, '', 'Signature=adhoc\nTeamIdentifier=not set\n')
            with patch.object(RUNNER, 'ROOT', root), patch.object(RUNNER, 'run', return_value=display), patch.object(RUNNER, 'inspect', side_effect=inspect):
                with self.assertRaisesRegex(RuntimeError, 'original built app changed'): RUNNER.measure(Path('/unused'))


if __name__ == '__main__': unittest.main()
