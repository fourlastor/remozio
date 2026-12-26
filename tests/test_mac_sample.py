"""The sample app uses invented data. These checks keep it out of the release builds."""
import pathlib
import plistlib
import re
import unittest

MAC = pathlib.Path(__file__).resolve().parents[1] / 'macos/app'


class MacSampleTests(unittest.TestCase):
    def test_the_xcode_project_does_not_contain_the_sample(self):
        project = (MAC / 'Remozio.xcodeproj/project.pbxproj').read_text()
        self.assertNotIn('Snapshots', project)
        self.assertNotRegex(project, r'Sample(Window|-Info)?\.(swift|plist|entitlements)')
        self.assertNotIn('macos.sample', project)

    def test_the_sources_exist_only_in_debug_builds(self):
        for name in ('Sample.swift', 'SampleWindow.swift'):
            source = (MAC / 'Snapshots' / name).read_text().strip()
            self.assertTrue(source.startswith('#if DEBUG\n') and source.endswith('\n#endif'), name)
            self.assertEqual(source.count('#endif'), 1, name)

    def test_the_sample_is_sandboxed_without_any_other_right(self):
        entitlements = plistlib.loads((MAC / 'Snapshots/Sample.entitlements').read_bytes())
        self.assertEqual(entitlements, {'com.apple.security.app-sandbox': True})

    def test_the_sample_has_its_own_identity(self):
        info = plistlib.loads((MAC / 'Snapshots/Sample-Info.plist').read_bytes())
        self.assertEqual(info['CFBundleIdentifier'], 'dev.sebastiano.remozio.macos.sample')
        self.assertEqual(info['CFBundleName'], 'Remozio Sample')
        project = (MAC / 'Remozio.xcodeproj/project.pbxproj').read_text()
        self.assertNotIn(info['CFBundleIdentifier'], re.findall(r'PRODUCT_BUNDLE_IDENTIFIER = "?([^";]+)', project))

    def test_the_sample_never_names_a_live_connection(self):
        live = r'forCurrentAccount|MacPairingControls|PresenceControls\(|MacSetupServiceControls|MacLoginItemControls|' \
               r'MacUninstallControls|NSXPC|xpc_|SecItem|SMAppService|URLSession|NWConnection|Process\(|/Library/'
        for name in ('Sample.swift', 'SampleWindow.swift'):
            self.assertNotRegex((MAC / 'Snapshots' / name).read_text(), live, name)


if __name__ == '__main__':
    unittest.main()
