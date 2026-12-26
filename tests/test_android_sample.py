"""The sample app uses invented data. These checks keep it out of the release builds."""
import pathlib
import re
import unittest
from xml.etree import ElementTree

ANDROID = pathlib.Path(__file__).resolve().parents[1] / 'android/app'


class AndroidSampleTests(unittest.TestCase):
    def test_only_the_sample_build_type_contains_the_sample(self):
        for path in ANDROID.glob('src/*/**/*'):
            kind = path.relative_to(ANDROID / 'src').parts[0]
            if kind != 'sample' and path.suffix in ('.kt', '.xml'):
                self.assertNotIn('.android.sample', path.read_text(), path)
        build = (ANDROID / 'build.gradle.kts').read_text()
        self.assertEqual(re.findall(r'"([^"\s]*sample[^"\s]*)"', build),
                         ['sample', '.sample', 'sample', 'sample', 'android/app/src/debug/res/raw/sample_command.cbor'])

    def test_the_sample_removes_every_component_and_right_of_the_app(self):
        name, node = '{http://schemas.android.com/apk/res/android}name', '{http://schemas.android.com/tools}node'

        def entries(kind):
            root = ElementTree.parse(ANDROID / 'src' / kind / 'AndroidManifest.xml').getroot()
            return [entry for entry in root.iter() if entry.get(name)]
        removed = {entry.get(name) for entry in entries('sample') if entry.get(node) == 'remove'}
        kept = {'android.permission.HIDE_OVERLAY_WINDOWS', 'android.permission.POST_NOTIFICATIONS',
                'android.permission.POST_PROMOTED_NOTIFICATIONS'}
        required = {entry.get(name) for entry in entries('main')
                    if entry.tag in ('uses-permission', 'activity', 'service', 'receiver') and entry.get(node) != 'remove'}
        self.assertEqual(required - removed, kept)


if __name__ == '__main__':
    unittest.main()
