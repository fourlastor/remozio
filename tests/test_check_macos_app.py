import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
SPEC = importlib.util.spec_from_file_location('check_macos_app', ROOT / 'scripts/check-macos-app.py')
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class MacAppBuildFailureTests(unittest.TestCase):
    def failure(self, code):
        """Runs a real process in place of xcodebuild, so that Python itself reports how it ended."""
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run([sys.executable, '-c', 'import os, signal, sys; print("build output", flush=True); ' + code],
                                    text=True, capture_output=True)
            with patch.object(CHECK, 'BUILD', Path(folder)), patch.object(CHECK, 'run', return_value=result), \
                    patch.object(CHECK, 'inspect_built_app') as inspect, self.assertRaises(RuntimeError) as raised:
                CHECK.check('Debug')
            inspect.assert_not_called()
            log = Path(folder) / 'xcodebuild-debug.log'
            self.assertIn('build output', log.read_text())
            self.assertTrue(str(raised.exception).endswith(f'; see {log}'))
            return str(raised.exception)

    def test_a_failed_build_names_its_exit_code(self):
        self.assertIn('Mac app build failed (exit code 65)', self.failure('sys.exit(65)'))

    def test_a_build_that_a_signal_ended_names_the_signal(self):
        self.assertIn('Mac app build failed (signal 9, SIGKILL)', self.failure('os.kill(os.getpid(), signal.SIGKILL)'))

    def test_a_signal_without_a_name_keeps_its_number(self):
        self.assertEqual(CHECK.exit_reason(-250), 'signal 250')


if __name__ == '__main__':
    unittest.main()
