"""Pull request and main push selection must run every job and core test that a change can affect, and everything when unsure."""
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
import unittest.mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('ci_pr_jobs', ROOT / 'scripts/ci-pr-jobs.py')
JOBS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(JOBS)
WORKFLOW = ROOT / '.github/workflows/checks.yml'
MAIN_OR_NIGHTLY = "(github.event_name == 'push' || github.event_name == 'schedule') && github.ref == 'refs/heads/main'"
KOTLIN = {'linux', 'mac_interop', 'ios', 'kotlin', 'android'}
SHARED_SWIFT = {'linux', 'mac', 'mac_experiments', 'mac_core', 'mac_interop'}

TEST_FILE = '''import XCTest
@testable import RemozioCore

private struct LocalFixture {
    let value = 1
}

struct SharedFixture {
    let value = 2
}

@MainActor
final class HeavyTests: XCTestCase {
    private var state = 0

    func testOne() {
        XCTAssertEqual(1, 1)
    }

    func testTwo() {
        XCTAssertEqual(2, 2)
    }

    private func helper() {}
}

final class LightTests: XCTestCase, @unchecked Sendable {
    func testThree() {}
}

extension HeavyTests {
    func testFour() {
        XCTAssertTrue(true)
    }
}
'''


def changed(*texts):
    """0-based indexes of the TEST_FILE lines that contain each text."""
    lines = TEST_FILE.splitlines()
    return {next(index for index, line in enumerate(lines) if text in line) for text in texts}


def select(*texts, used_elsewhere=lambda name: True, users=lambda name: set()):
    return JOBS.tests_for_changes(TEST_FILE, changed(*texts), 'M', {'HeavyTests', 'LightTests'}, {'HeavyTests'},
                                  used_elsewhere, users)


class GitRepository:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.env = {**os.environ, 'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid',
                    'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.invalid',
                    'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1'}
        self.git('init', '--quiet', '--initial-branch=main')

    def git(self, *arguments):
        return subprocess.run(['git', *arguments], cwd=self.directory, env=self.env, text=True, check=True,
                              capture_output=True).stdout.strip()

    def write(self, path, text):
        (self.directory / path).parent.mkdir(parents=True, exist_ok=True)
        (self.directory / path).write_text(text)

    def commit(self, message):
        self.git('add', '--all')
        self.git('commit', '--quiet', '-m', message)

    def merge(self, branch):
        """Merge `branch` into main after main moved on, as GitHub builds a pull request merge commit."""
        self.git('switch', '--quiet', 'main')
        self.write('README.md', self.git('rev-parse', 'HEAD'))
        self.commit('main moves on')
        self.git('merge', '--quiet', '--no-ff', '-m', 'merge', branch)
        return self.git('rev-parse', 'HEAD^1'), self.git('rev-parse', 'HEAD')


@contextlib.contextmanager
def working_directory(path):
    current = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(current)


class JobSelectionTests(unittest.TestCase):
    def test_unclaimed_and_shared_build_paths_run_every_job(self):
        for path in ('scripts/check.sh', '.github/workflows/checks.yml', '.github/other.json',
                     'gradle/libs.versions.toml', 'build.gradle.kts', 'settings.gradle.kts', 'gradle.properties',
                     'gradlew', '.gitignore', 'third-party/cloudflared/pin.json', 'protocol/vectors/a.json',
                     'protocol/vectors/a.md', 'protocol/other/a.md', 'unknown/file.txt'):
            with self.subTest(path=path):
                self.assertEqual(JOBS.jobs_for(path), JOBS.EVERY_JOB)

    def test_documentation_and_test_weights_run_only_the_python_checks(self):
        for path in ('docs/design-decisions.md', 'README.md', 'AGENTS.md', 'LICENSE', JOBS.WEIGHTS,
                     'protocol/session-envelope.md', 'protocol/README.md'):
            with self.subTest(path=path):
                self.assertEqual(JOBS.jobs_for(path), frozenset())

    def test_protocol_documentation_runs_no_job_unless_a_vector_changes_with_it(self):
        self.assertEqual(JOBS.select(['protocol/pairing-invitation-v2.md']), set())
        self.assertEqual(JOBS.select(['protocol/pairing-invitation-v2.md', 'protocol/vectors/pairing-invitation-v2.json']),
                         set(JOBS.EVERY_JOB))
        self.assertEqual(JOBS.select(['protocol/vectors/pairing-invitation-v2.json']), set(JOBS.EVERY_JOB))

    def test_each_area_runs_the_jobs_that_build_it(self):
        cases = {
            'protocol/kotlin/src/commonMain/kotlin/A.kt': KOTLIN,
            'phone/core/build.gradle.kts': KOTLIN,
            'tools/dev-invitation/src/main/kotlin/A.kt': KOTLIN,
            'android/app/src/main/A.kt': {'android'},
            'push-relay/src/index.ts': {'push_relay'},
            'push-relay/README.md': {'push_relay'},
            'ios/Remozio/A.swift': {'ios'},
            '.maestro/flow.yaml': {'ios'},
            'protocol/swift/Sources/A.swift': SHARED_SWIFT,
            'host/shared-core/Sources/A.swift': SHARED_SWIFT,
            'macos/core/Sources/A.swift': {'mac', 'mac_experiments', 'mac_core', 'mac_interop'},
            'macos/core/Tests/RemozioCoreTests/ATests.swift': {'mac', 'mac_experiments', 'mac_core', 'mac_interop'},
            'macos/app/App/A.swift': {'mac', 'mac_experiments', 'mac_interop'},
            'macos/app/CommandMonitor/MonitorMain.c': {'mac', 'mac_experiments', 'mac_core', 'mac_interop'},
            'experiments/macos/Sources/A.swift': {'linux', 'mac_experiments', 'mac_interop'},
            'experiments/command-frontend/live-child.c': {'linux', 'mac_experiments', 'mac_core', 'mac_interop'},
            'experiments/release-signing/Sources/ReleaseSigningProbe/main.swift': {'linux', 'mac', 'mac_experiments',
                                                                                  'mac_interop'},
            'tests/test_xctest_shards.py': {'mac_experiments'},
            '.agents/skills/babysit-pr/scripts/gh_pr_watch.py': {'mac_experiments'},
        }
        for path, jobs in cases.items():
            with self.subTest(path=path):
                self.assertEqual(JOBS.jobs_for(path), jobs)

    def test_a_swift_package_manifest_or_lockfile_runs_every_swift_job(self):
        for path in ('experiments/sparkle-probe/Package.swift', 'macos/app/Package.resolved',
                     'ios/Remozio.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved'):
            with self.subTest(path=path):
                self.assertTrue(SHARED_SWIFT | {'ios'} <= JOBS.jobs_for(path))

    def test_selection_is_the_union_of_its_paths(self):
        self.assertEqual(JOBS.select(['android/app/A.kt', 'ios/Remozio/A.swift', 'docs/a.md']), {'android', 'ios'})
        self.assertEqual(JOBS.select([]), set())

    def test_the_workflow_gates_each_selected_job_on_its_output(self):
        text = WORKFLOW.read_text()
        for name in (*JOBS.JOBS, 'mac_core_mode', 'mac_core_tests', 'mac_release'):
            with self.subTest(name=name):
                self.assertIn(f'{name}: ${{{{ steps.select.outputs.{name} }}}}', text)
        for job in JOBS.JOBS:
            with self.subTest(job=job):
                self.assertRegex(text, rf"needs\.changes\.outputs\.{job} == 'true'")
        for job, output in JOBS.WORKFLOW_JOBS.items():
            with self.subTest(gate=job):
                body, _ = self.job_steps(text, job)
                condition = re.search(r'^    if: (.*)$', body, re.MULTILINE).group(1)
                name = f'needs.changes.outputs.{output}'
                # Only 'true' runs a job on a pull request. Elsewhere only 'false' stops it, so a selection that failed
                # and has no outputs runs every job.
                self.assertEqual(condition, f"${{{{ !cancelled() && {name} != 'false' && "
                                            f"(github.event_name != 'pull_request' || {name} == 'true') }}}}")

    def test_a_main_push_compares_with_the_last_run_that_succeeded(self):
        body, steps = self.job_steps(WORKFLOW.read_text(), 'changes')
        self.assertIn('      actions: read', body)
        step = next(step for step in steps if step.startswith('name: Select the jobs'))
        script = step.split('        run: |\n', 1)[1]
        self.assertIn('--branch main --event push \\\n              --status success --limit 1 ', script)
        self.assertNotIn('failure', script)
        cases = [('a run', 'push', 'echo abc', 'true', '--main-base abc '), ('no run', 'push', 'true', 'true', '--main-base  '),
                 ('no answer', 'push', 'exit 1', 'true', '--main-base  '),
                 ('a commit that cannot be fetched', 'push', 'echo abc', 'exit 1', '--main-base abc '),
                 ('nightly', 'schedule', 'exit 1', 'exit 1', '--all '), ('manual', 'workflow_dispatch', 'exit 1', 'exit 1', '--all '),
                 ('pull request', 'pull_request', 'exit 1', 'exit 1', '--merge-commit HEAD ')]
        for name, event, gh, git, arguments in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                log = Path(directory, 'log')
                for tool, line in (('gh', gh), ('git', git), ('python3', f'for a in "$@"; do printf "%s " "$a"; done > "{log}"')):
                    stub = Path(directory, tool)
                    stub.write_text(f'#!/bin/sh\n{line}\n')
                    stub.chmod(0o755)
                subprocess.run(['bash', '-eo', 'pipefail', '-c', script], check=True, capture_output=True, env={
                    'PATH': f'{directory}:/usr/bin:/bin', 'GITHUB_EVENT_NAME': event, 'GITHUB_REPOSITORY': 'owner/name',
                    'GITHUB_OUTPUT': str(Path(directory, 'output'))})
                self.assertIn(f'ci-pr-jobs.py {arguments}--github-output ', log.read_text())

    def job_steps(self, text, job):
        body = re.search(rf'^  {job}:\n((?:(?:    .*)?\n)+?)(?=^  [a-z-]+:\n|\Z)', text, re.MULTILINE).group(1)
        return body, re.split(r'^      - ', body, flags=re.MULTILINE)

    def test_gradle_downloads_save_on_main_even_after_a_failure_but_only_after_resolution_succeeded(self):
        text = WORKFLOW.read_text()
        main = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
        for job in ('linux-protocol', 'mac-interop', 'ios', 'kotlin', 'android'):
            with self.subTest(job=job):
                _, steps = self.job_steps(text, job)
                saves = [index for index, step in enumerate(steps) if step.startswith('name: Save Gradle downloads')]
                self.assertEqual(len(saves), 1)
                save = steps[saves[0]]
                gradle_ids = [re.search(r'^        id: (\S+)', step, re.MULTILINE).group(1)
                              for step in steps[:saves[0]] if 'gradlew' in step or 'build-ios-app' in step]
                self.assertIn('gradle', gradle_ids)
                condition = re.search(r'^        if: (.*)$', save, re.MULTILINE).group(1)
                self.assertTrue(condition.startswith(f'always() && {main} && '), condition)
                self.assertIn("steps.gradle-cache.outputs.cache-hit != 'true'", condition)
                for step_id in gradle_ids:
                    self.assertIn(f"steps.{step_id}.outcome == 'success'", condition)
                self.assertFalse(any('gradlew' in step for step in steps[saves[0] + 1:]))
        _, steps = self.job_steps(text, 'ios')
        self.assertIn("steps.gradle-app.outcome == 'success'", next(step for step in steps if 'Save Gradle' in step))

    def test_only_the_two_cache_jobs_may_write_actions(self):
        text = WORKFLOW.read_text()
        jobs = re.findall(r'^  ([a-z-]+):\n((?:(?:    .*)?\n)+?)(?=^  [a-z-]+:\n|\Z)',
                          text.split('\njobs:\n', 1)[1], re.MULTILINE)
        writers = {name for name, body in jobs if re.search(r'^\s+actions: write', body, re.MULTILINE)}
        self.assertEqual(writers, {'cache-prepare', 'cache-cleanup'})
        self.assertNotRegex(text.split('\njobs:\n', 1)[0], 'actions: write')
        for name, body in jobs:
            if name in writers:
                with self.subTest(job=name):
                    self.assertIn({'cache-prepare': "github.event_name == 'push' && github.ref == 'refs/heads/main'",
                                   'cache-cleanup': MAIN_OR_NIGHTLY}[name], body)
                    self.assertNotRegex(body, r'gradlew|check\.sh|xcodebuild|swift (build|test)')

    def test_cache_prepare_compares_with_the_last_main_run_that_ran(self):
        _, steps = self.job_steps(WORKFLOW.read_text(), 'cache-prepare')
        step = next(step for step in steps if step.startswith('name: Compare the Mac cache settings'))
        script = step.split('        run: |\n', 1)[1]
        # A run that a newer push replaced has the conclusion "cancelled", and it never saved or deleted an entry.
        self.assertIn('select(.conclusion == "success" or .conclusion == "failure")', script)
        cases = [('a run that ran', 'echo last', 'last'), ('no such run', 'true', 'before'), ('no answer', 'exit 1', 'before')]
        for name, answer, base in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                log = Path(directory, 'log')
                for tool, body in (('gh', answer), ('git', 'true'), ('python3', f'echo "$@" > "{log}"')):
                    stub = Path(directory, tool)
                    stub.write_text(f'#!/bin/sh\n{body}\n')
                    stub.chmod(0o755)
                subprocess.run(['bash', '-eo', 'pipefail', '-c', script], check=True, capture_output=True, env={
                    'PATH': f'{directory}:/usr/bin:/bin', 'BEFORE': 'before', 'GITHUB_REPOSITORY': 'owner/name',
                    'GITHUB_OUTPUT': str(Path(directory, 'output'))})
                self.assertIn(f'settings-changed --base {base} ', log.read_text())

    def test_cache_prepare_deletes_mac_generations_before_the_mac_jobs_run(self):
        text = WORKFLOW.read_text()
        body, steps = self.job_steps(text, 'cache-prepare')
        self.assertIn('runs-on: ubuntu-latest', body)
        self.assertIn("    if: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}\n", body)
        self.assertIn('scripts/ci-build-cache.py settings-changed --base "$BASE"', body)
        delete = next(step for step in steps if step.startswith("name: Delete main's superseded Mac cache entries"))
        self.assertIn("if: steps.settings.outputs.changed == 'true'", delete)
        self.assertIn('continue-on-error: true', delete)
        self.assertIn('for scope in mac experiments interop', delete)
        self.assertIn('--replace "mac-build-v1-$scope-"', delete)
        self.assertNotIn('--keep', delete)
        # Pull requests and manual runs never save. The nightly run does, since a new runner image changes the identity.
        condition = (f"        if: >-\n          {MAIN_OR_NIGHTLY} &&\n"
                     "          steps.build-cache.outputs.cache-hit != 'true' && steps.build-cache-manifest.outputs.save == 'true'\n")
        for job in ('mac', 'mac-experiments', 'mac-interop'):
            with self.subTest(job=job):
                body, steps = self.job_steps(text, job)
                self.assertIn('    needs: [changes, cache-prepare]\n', body)
                # !cancelled() keeps the job running when cache-prepare is skipped (pull requests) or fails.
                self.assertRegex(body, r"    if: \$\{\{ !cancelled\(\) && ")
                self.assertNotIn('prune-ci-caches', body)
                names = [step.splitlines()[0] for step in steps]
                save = next(i for i, name in enumerate(names) if name.startswith('name: Save validated'))
                self.assertIn('        id: build-cache-save\n', steps[save])
                self.assertIn(condition, steps[save])
                report = steps[save + 1]
                self.assertIn("if: always() && steps.build-cache-save.outcome == 'failure'", report)
                self.assertIn('main may have no cache', report)

    def test_the_nightly_run_prunes_only_families_whose_entry_it_has_on_main(self):
        body, _ = self.job_steps(WORKFLOW.read_text(), 'cache-cleanup')
        self.assertIn(f'    if: ${{{{ !cancelled() && {MAIN_OR_NIGHTLY} }}}}\n', body)
        self.assertIn('if [ "$GITHUB_EVENT_NAME" = schedule ]; then set -- "$@" --require-kept; fi\n', body)
        for job in ('mac', 'mac-experiments', 'mac-interop'):
            self.assertIn(f'${{{{ needs.{job}.outputs.build-key }}}}', body)

    def test_only_pull_request_runs_cancel_an_older_run_of_their_group(self):
        text = WORKFLOW.read_text()
        concurrency = re.search(r'^concurrency:\n((?:  .*\n)+)', text, re.MULTILINE)
        self.assertIsNotNone(concurrency)
        lines = [line.strip() for line in concurrency.group(1).splitlines() if not line.strip().startswith('#')]
        self.assertIn("group: checks-${{ github.event_name }}-${{ github.event.pull_request.number || github.ref }}", lines)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", lines)
        self.assertEqual(text.count('cancel-in-progress:'), 1)

    def test_the_mac_build_builds_only_the_debug_app_on_a_pull_request_that_changes_no_release_input(self):
        text = WORKFLOW.read_text()
        self.assertEqual(text.count('REMOZIO_MAC_APP_CONFIGURATIONS'), 1)
        self.assertIn("REMOZIO_MAC_APP_CONFIGURATIONS: ${{ github.event_name == 'pull_request' && "
                      "needs.changes.outputs.mac_release == 'false' && 'Debug' || 'Debug,Release' }}", text)


class ReleaseSelectionTests(unittest.TestCase):
    def test_app_release_signing_package_and_shared_inputs_build_the_release_app(self):
        for path in ('macos/app/App/RemozioApp.swift', 'macos/app/Remozio.xcodeproj/project.pbxproj',
                     'macos/app/Authority/Info.plist', 'macos/app/CommandMonitor/MonitorMain.c',
                     'experiments/release-signing/Sources/ReleaseSigningProbe/main.swift',
                     'macos/core/Package.resolved', 'protocol/swift/Package.swift',
                     'scripts/generate-macos-release-manifest.py', 'scripts/check-macos-app.py',
                     '.github/workflows/checks.yml', 'third-party/cloudflared/pin.json', '.gitignore'):
            with self.subTest(path=path):
                self.assertIsNotNone(JOBS.release_reason(['docs/a.md', path]))

    def test_other_changes_build_only_the_debug_app(self):
        self.assertIsNone(JOBS.release_reason([]))
        for path in ('macos/core/Sources/RemozioCore/A.swift', 'macos/core/Tests/RemozioCoreTests/ATests.swift',
                     'protocol/swift/Sources/A.swift', 'host/shared-core/Sources/A.swift', 'macos/ui-adapters/A.swift',
                     'experiments/macos/Sources/A.swift', 'tests/test_macos_release_manifest.py', 'docs/a.md',
                     'gradle/libs.versions.toml', 'gradle.properties', 'gradlew', 'android/app/A.kt'):
            with self.subTest(path=path):
                self.assertIsNone(JOBS.release_reason([path]))


    def test_conditional_compilation_lines_are_found_in_added_and_removed_diff_lines(self):
        diff = '--- a/A.swift\n+++ b/A.swift\n@@ -1 +1 @@\n-let a = 1\n+let a = 2\n'
        self.assertIsNone(JOBS.conditional_change(diff))
        for line in ('+#if DEBUG', '-#endif', '+    #else', '- #elseif os(macOS)', '+let isDebug = DEBUG_BUILD'):
            with self.subTest(line=line):
                self.assertEqual(JOBS.conditional_change(diff + line + '\n'), line)
        self.assertIsNone(JOBS.conditional_change(diff + ' #if DEBUG\n'))  # Unchanged context is not a change.
        self.assertIsNone(JOBS.conditional_change(diff + '+if #available(macOS 26, *) {}\n'))

    def test_pull_request_merges_build_the_release_app_for_core_conditional_compilation(self):
        source = 'macos/core/Sources/RemozioCore/Seam.swift'
        base_text = 'let a = 1\n#if canImport(Darwin)\nlet b = 2\n#endif\nlet mode = "release"\n'
        cases = {
            'directive-added': (source, base_text.replace('let a = 1\n', '#if DEBUG\nlet a = 1\n#endif\n'), True),
            'directive-removed': (source, base_text.replace('#if canImport(Darwin)\n', '').replace('#endif\n', ''),
                                  True),
            'debug-line-changed': (source, base_text.replace('let b = 2', 'let b = DEBUG_LEVEL'), True),
            'protocol-directive': ('protocol/swift/Sources/P.swift', '#if DEBUG\nlet p = 1\n#endif\n', True),
            'ordinary-change': (source, base_text.replace('let a = 1', 'let a = 3'), False),
            'test-directive': ('macos/core/Tests/RemozioCoreTests/SeamTests.swift', '#if DEBUG\nlet t = 1\n#endif\n',
                               False),
        }
        # Each case starts from the same base in its own repository, because each merge moves main on.
        for branch, (path, text, release) in cases.items():
            with self.subTest(branch=branch), tempfile.TemporaryDirectory() as directory, \
                    working_directory(directory):
                repository = GitRepository(directory)
                repository.write(source, base_text)
                repository.write('protocol/swift/Sources/P.swift', 'let p = 1\n')
                repository.write('macos/core/Tests/RemozioCoreTests/SeamTests.swift', 'let t = 1\n')
                repository.commit('base')
                repository.git('switch', '--quiet', '-c', branch, 'main')
                repository.write(path, text)
                repository.commit(branch)
                base, merge = repository.merge(branch)
                paths = [name for name in JOBS.changed_paths(merge) if name != 'README.md']
                self.assertEqual(JOBS.release_reason(paths, base, merge) is not None, release)
                self.assertIsNone(JOBS.release_reason(paths))  # Without the diff, only the paths count.


class CoreTestSelectionTests(unittest.TestCase):
    def test_a_test_method_change_in_a_heavy_class_selects_that_method(self):
        self.assertEqual(select('XCTAssertEqual(2, 2)'), {'M.HeavyTests/testTwo'})
        self.assertEqual(select('func testOne', 'XCTAssertTrue(true)'),
                         {'M.HeavyTests/testOne', 'M.HeavyTests/testFour'})

    def test_a_change_outside_the_test_methods_of_a_heavy_class_selects_the_class(self):
        self.assertEqual(select('private func helper'), {'M.HeavyTests'})
        self.assertEqual(select('private var state', 'XCTAssertEqual(2, 2)'), {'M.HeavyTests'})

    def heavy_selection(self, text, *needles):
        lines = text.splitlines()
        changed_lines = {next(index for index, line in enumerate(lines) if needle in line) for needle in needles}
        return JOBS.tests_for_changes(text, changed_lines, 'M', {'HeavyTests'}, {'HeavyTests'}, lambda name: True,
                                      lambda name: set())

    def test_one_line_tests_each_own_only_their_line(self):
        text = ('final class HeavyTests: XCTestCase {\n'
                '    func testA() throws { try run("a") }\n'
                '    func testB() throws { try run("b", flag: true) }\n'
                '    func testC() throws {\n'
                '        try run("c")\n'
                '    }\n'
                '    private func run(_ mode: String, flag: Bool = false) throws {}\n'
                '}\n')
        self.assertEqual(self.heavy_selection(text, 'run("b"'), {'M.HeavyTests/testB'})
        self.assertEqual(self.heavy_selection(text, 'run("a")'), {'M.HeavyTests/testA'})
        self.assertEqual(self.heavy_selection(text, 'try run("c")'), {'M.HeavyTests/testC'})
        self.assertEqual(self.heavy_selection(text, 'private func run'), {'M.HeavyTests'})

    def test_braces_in_strings_and_comments_do_not_move_a_span(self):
        text = ('final class HeavyTests: XCTestCase {\n'
                '    func testA() {\n'
                '        XCTAssertEqual("}", "{") // }\n'
                '        let json = """\n'
                '        {"a": 1}}\n'
                '        """\n'
                '        XCTAssertFalse(json.isEmpty)\n'
                '    }\n'
                '    func testB() {}\n'
                '}\n')
        self.assertEqual(self.heavy_selection(text, 'XCTAssertFalse'), {'M.HeavyTests/testA'})
        self.assertEqual(self.heavy_selection(text, 'func testB'), {'M.HeavyTests/testB'})

    def last_test_then_helper(self, body_line):
        """A class whose last test, testB, holds `body_line`, followed by a helper (the reviewer's reproduction)."""
        return ('final class HeavyTests: XCTestCase {\n'
                '    func testA() {}\n'
                '    func testB() {\n'
                f'{body_line}\n'
                '        XCTAssertTrue(true)\n'
                '    }\n'
                '    private func helper() {\n'
                '        work()\n'
                '    }\n'
                '}\n')

    def helper_selection(self, text, needle):
        lines = text.splitlines()
        users = []
        changed_line = next(index for index, line in enumerate(lines) if needle in line)
        found = JOBS.tests_for_changes(text, {changed_line}, 'M', {'HeavyTests'}, {'HeavyTests'},
                                       lambda name: True, lambda name: users.append(name) or {'N.UserTests'})
        return found, users

    def test_braces_in_nested_interpolations_and_raw_strings_do_not_count(self):
        for body in ('        XCTAssertEqual("\\(xs.map { "{" })", "")',
                     '        XCTAssertEqual("a\\(f("\\(g("{"))"))b", "")',
                     '        let json = #"{"a": "\\"}"#, raw = ##"}"#"##',
                     '        let value = #"\\#(xs.map { "{" })"#'):
            with self.subTest(body=body):
                text = self.last_test_then_helper(body)
                lines = text.splitlines()
                spans = JOBS.test_spans(lines, JOBS.owners(lines, {'HeavyTests'}))
                self.assertEqual(spans[('HeavyTests', 'testB')], range(2, 6))
                self.assertEqual(self.helper_selection(text, 'work()'),
                                 ({'M.HeavyTests', 'N.UserTests'}, ['HeavyTests']))
                self.assertEqual(self.helper_selection(text, 'XCTAssertTrue')[0], {'M.HeavyTests/testB'})

    def test_a_line_the_scanner_cannot_read_makes_the_class_ambiguous(self):
        for body in ('        let text = "{ never closed', '        XCTAssertEqual("\\(f("""', ):
            with self.subTest(body=body):
                text = self.last_test_then_helper(body)
                lines = text.splitlines()
                self.assertEqual(JOBS.test_spans(lines, JOBS.owners(lines, {'HeavyTests'})), {})
                self.assertEqual(self.helper_selection(text, 'XCTAssertTrue'),
                                 ({'M.HeavyTests', 'N.UserTests'}, ['HeavyTests']))

    def test_a_brace_in_a_block_comment_does_not_count(self):
        for body in ('        /* { */', '        /* nested /* { */ } { */',
                     '        /* opens {\n         over lines */'):
            with self.subTest(body=body):
                text = self.last_test_then_helper(body)
                lines = text.splitlines()
                spans = JOBS.test_spans(lines, JOBS.owners(lines, {'HeavyTests'}))
                closing = next(index for index, line in enumerate(lines) if 'XCTAssertTrue' in line) + 1
                self.assertEqual(spans[('HeavyTests', 'testB')], range(2, closing + 1))
                self.assertEqual(self.helper_selection(text, 'work()')[0], {'M.HeavyTests', 'N.UserTests'})
                self.assertEqual(self.helper_selection(text, 'XCTAssertTrue')[0], {'M.HeavyTests/testB'})

    def test_a_closing_brace_away_from_the_func_indentation_makes_the_class_ambiguous(self):
        # A brace that the scanner miscounts would end a span on a line at another indentation, such as the class's
        # closing brace at column 0. Any such span makes the class ambiguous.
        text = ('final class HeavyTests: XCTestCase {\n'
                '    func testA() {\n'
                '        work()\n'
                '      }\n'
                '}\n')
        lines = text.splitlines()
        self.assertEqual(JOBS.test_spans(lines, JOBS.owners(lines, {'HeavyTests'})), {})

    def test_an_ambiguous_span_selects_the_whole_class_and_its_users(self):
        cases = {
            'code after the closing brace': ('final class HeavyTests: XCTestCase {\n'
                                             '    func testA() { work() }; func helper() {}\n'
                                             '    func testB() {\n'
                                             '        work()\n'
                                             '    }\n'
                                             '}\n'),
            'braces that never balance': ('final class HeavyTests: XCTestCase {\n'
                                          '    func testA() {\n'
                                          '        work()\n'
                                          '    func testB() {\n'
                                          '        work()\n'),
            'a test nested in a test': ('final class HeavyTests: XCTestCase {\n'
                                        '    func testA() {\n'
                                        '        func testInner() { work() }\n'
                                        '        testInner()\n'
                                        '    }\n'
                                        '    func testB() {\n'
                                        '        work()\n'
                                        '    }\n'
                                        '}\n'),
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                lines = text.splitlines()
                changed_line = max(index for index, line in enumerate(lines) if 'work()' in line)
                users = []
                found = JOBS.tests_for_changes(text, {changed_line}, 'M', {'HeavyTests'}, {'HeavyTests'},
                                               lambda name: True, lambda name: users.append(name) or {'N.UserTests'})
                self.assertEqual(found, {'M.HeavyTests', 'N.UserTests'})
                self.assertEqual(users, ['HeavyTests'])

    def test_a_change_in_another_class_selects_the_whole_class(self):
        self.assertEqual(select('func testThree'), {'M.LightTests'})
        self.assertEqual(select('final class LightTests'), {'M.LightTests'})
        self.assertEqual(select('@MainActor'), {'M.HeavyTests'})

    def test_imports_blank_lines_and_comments_select_nothing(self):
        self.assertEqual(select('import XCTest', '@testable import'), set())
        lines = TEST_FILE.splitlines()
        blank = {index for index, line in enumerate(lines) if not line.strip()}
        self.assertEqual(JOBS.tests_for_changes(TEST_FILE, blank, 'M', {'HeavyTests'}, set(), lambda name: True,
                                                lambda name: set()), set())

    def test_file_local_support_selects_the_classes_of_its_file(self):
        self.assertEqual(select('private struct LocalFixture'), {'M.HeavyTests', 'M.LightTests'})
        self.assertEqual(select('let value = 2', used_elsewhere=lambda name: False), {'M.HeavyTests', 'M.LightTests'})

    def test_shared_support_needs_the_full_suite(self):
        self.assertIsNone(select('let value = 2'))

    def test_a_change_outside_the_test_methods_of_a_class_also_selects_its_users(self):
        users = {'HeavyTests': {'N.CallerTests'}, 'LightTests': {'N.OtherTests'}}
        asked = []

        def lookup(name):
            asked.append(name)
            return users[name]

        self.assertEqual(select('private func helper', users=lookup), {'M.HeavyTests', 'N.CallerTests'})
        self.assertEqual(select('final class LightTests', users=lookup), {'M.LightTests', 'N.OtherTests'})
        asked.clear()
        # A change inside a test method cannot reach another class, so it asks for no users.
        self.assertEqual(select('XCTAssertEqual(2, 2)', 'func testThree', users=lookup),
                         {'M.HeavyTests/testTwo', 'M.LightTests'})
        self.assertEqual(asked, [])
        self.assertIsNone(select('private func helper', users=lambda name: None))

    def test_the_weights_name_existing_core_test_classes_and_methods(self):
        # A weights change runs no Mac job, so a stale or misspelled name must fail here instead.
        document = json.loads((ROOT / JOBS.WEIGHTS).read_text())
        self.assertEqual(set(document), {'source', 'weights', 'methods'})
        self.assertIsInstance(document['source'], str)
        methods = {}
        for path in (ROOT / JOBS.CORE_TESTS).rglob('*.swift'):
            text = path.read_text()
            for test_class in JOBS.TEST_CLASS.findall(text):
                methods.setdefault(test_class, set()).update(name for _, name in JOBS.TEST_METHOD.findall(text))
        for test_class, seconds in document['weights'].items():
            with self.subTest(test_class=test_class):
                self.assertIn(test_class, methods)
                self.assertIsInstance(seconds, (int, float))
                self.assertGreaterEqual(seconds, 0)
        for test_class, table in document['methods'].items():
            with self.subTest(test_class=test_class):
                self.assertIn(test_class, document['weights'])
                for method, seconds in table.items():
                    self.assertIn(method, methods[test_class])
                    self.assertIsInstance(seconds, (int, float))
                    self.assertGreaterEqual(seconds, 0)

    def test_a_weights_change_alone_selects_no_core_tests_and_no_release_build(self):
        self.assertEqual(JOBS.select([JOBS.WEIGHTS]), set())
        self.assertIsNone(JOBS.release_reason([JOBS.WEIGHTS]))

    def test_a_slow_test_exceptions_change_alone_runs_only_the_python_checks(self):
        self.assertEqual(JOBS.jobs_for(JOBS.SLOW_TESTS), frozenset())
        self.assertEqual(JOBS.select([JOBS.SLOW_TESTS]), set())
        self.assertIsNone(JOBS.release_reason([JOBS.SLOW_TESTS]))

    def test_the_smoke_classes_are_weighted_core_classes_that_need_no_app(self):
        weights = json.loads((ROOT / JOBS.WEIGHTS).read_text())['weights']
        for name in JOBS.SMOKE_CLASSES:
            with self.subTest(name=name):
                module, test_class = name.split('.')
                self.assertEqual(module, 'RemozioCoreTests')
                self.assertLess(weights[test_class], 10)
                self.assertTrue((ROOT / f'macos/core/Tests/RemozioCoreTests/{test_class}.swift').is_file())
        self.assertLess(sum(weights[name.split('.')[1]] for name in JOBS.SMOKE_CLASSES), 60)

    def test_admission_barriers_are_existing_core_sources(self):
        for path in JOBS.ADMISSION_BARRIERS:
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file())

    def test_pull_request_merges_choose_full_selected_or_no_core_tests(self):
        with tempfile.TemporaryDirectory() as directory, working_directory(directory):
            repository = GitRepository(directory)
            core = 'macos/core/Tests/RemozioCoreTests/'
            repository.write(core + 'HeavyTests.swift', TEST_FILE)
            repository.write(core + 'Other.swift', 'func useShared() { _ = SharedFixture() }\n')
            repository.write('macos/core/Sources/A.swift', 'let a = 1\n')
            repository.write(JOBS.ADMISSION_BARRIERS[0], 'let barrier = 1\n')
            repository.write('macos/app/App/A.swift', 'let a = 1\n')
            repository.write('android/A.kt', 'class A\n')
            repository.commit('base')
            cases = {
                'test-method': ((core + 'HeavyTests.swift', TEST_FILE.replace('(2, 2)', '(2, 3)')),
                                ('selected', ['RemozioCoreTests.HeavyTests'])),
                'new-test-file': ((core + 'NewTests.swift', 'import XCTest\nfinal class NewTests: XCTestCase {\n'
                                   '    func testNew() {}\n}\n'), ('selected', ['RemozioCoreTests.NewTests'])),
                'core-source': (('macos/core/Sources/A.swift', 'let a = 2\n'),
                                ('selected', sorted(JOBS.SMOKE_CLASSES))),
                'admission-barrier': ((JOBS.ADMISSION_BARRIERS[0], 'let barrier = 2\n'), ('full', [])),
                'shared-support': ((core + 'HeavyTests.swift', TEST_FILE.replace('value = 2', 'value = 3')),
                                   ('full', [])),
                'fixture': ((core + 'Fixtures/tls/cert.pem', 'pem\n'), ('full', [])),
                'package': (('macos/core/Package.resolved', '{}\n'), ('full', [])),
                'script': (('scripts/check.sh', 'true\n'), ('full', [])),
                'gradle': (('gradle.properties', 'a=b\n'), ('selected', sorted(JOBS.SMOKE_CLASSES))),
            }
            for branch, ((path, text), expected) in cases.items():
                with self.subTest(branch=branch):
                    repository.git('switch', '--quiet', '-c', branch, 'main')
                    repository.write(path, text)
                    repository.commit(branch)
                    base, merge = repository.merge(branch)
                    paths = [name for name in JOBS.changed_paths(merge) if name != 'README.md']
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(JOBS.core_test_plan(paths, base, merge), expected)

            repository.git('switch', '--quiet', '-c', 'app-only', 'main')
            repository.write('macos/app/App/A.swift', 'let a = 2\n')
            repository.commit('app')
            repository.merge('app-only')
            output = Path(directory) / 'output'
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(JOBS.main(['--merge-commit', 'HEAD', '--github-output', str(output)]), 0)
            values = dict(line.split('=', 1) for line in output.read_text().splitlines())
            self.assertEqual(values['mac'], 'true')
            self.assertEqual(values['mac_core'], 'false')
            self.assertEqual(values['android'], 'false')
            self.assertEqual(values['mac_release'], 'true')

            output.unlink()  # Otherwise the next commit would add it, and as a top-level file it runs every job.
            repository.git('switch', '--quiet', '-c', 'core-only', 'main')
            repository.write('macos/core/Sources/A.swift', 'let a = 3\n')
            repository.commit('core')
            repository.merge('core-only')
            with tempfile.TemporaryDirectory() as elsewhere, contextlib.redirect_stdout(io.StringIO()) as printed:
                output = Path(elsewhere) / 'output'
                self.assertEqual(JOBS.main(['--merge-commit', 'HEAD', '--github-output', str(output)]), 0)
                values = dict(line.split('=', 1) for line in output.read_text().splitlines())
            self.assertIn('Mac build: Debug app only', printed.getvalue())
            self.assertEqual((values['mac'], values['mac_core'], values['mac_release']), ('true', 'true', 'false'))

    def test_a_helper_change_selects_the_classes_that_call_it_from_other_files(self):
        heavy = ('import XCTest\nfinal class HeavyTests: XCTestCase {\n    static func withFixture() -> Int { 1 }\n\n'
                 '    func testOne() { XCTAssertEqual(Self.withFixture(), 1) }\n}\n')
        caller = ('import XCTest\nfinal class CallerTests: XCTestCase {\n'
                  '    func testCalls() { XCTAssertEqual(HeavyTests.withFixture(), 1) }\n}\n')
        middle = ('import XCTest\nfinal class MiddleTests: XCTestCase {\n'
                  '    static func viaHeavy() -> Int { HeavyTests.withFixture() }\n\n'
                  '    func testMiddle() { XCTAssertEqual(Self.viaHeavy(), 1) }\n}\n')
        far = ('import XCTest\nfinal class FarTests: XCTestCase {\n'
               '    func testFar() { XCTAssertEqual(MiddleTests.viaHeavy(), 1) }\n}\n')
        unrelated = 'import XCTest\nfinal class UnrelatedTests: XCTestCase {\n    func testAlone() {}\n}\n'
        commented = ('import XCTest\n// HeavyTests covers the fixture.\nfinal class NoteTests: XCTestCase {\n'
                     '    func testNote() {}\n}\n')
        core = 'macos/core/Tests/RemozioCoreTests/'
        with tempfile.TemporaryDirectory() as directory, working_directory(directory):
            repository = GitRepository(directory)
            for name, text in (('HeavyTests', heavy), ('CallerTests', caller), ('MiddleTests', middle),
                               ('FarTests', far), ('UnrelatedTests', unrelated), ('NoteTests', commented)):
                repository.write(f'{core}{name}.swift', text)
            repository.commit('base')
            cases = {
                'helper': (heavy.replace('{ 1 }', '{ 2 }'),
                           ['RemozioCoreTests.CallerTests', 'RemozioCoreTests.FarTests',
                            'RemozioCoreTests.HeavyTests', 'RemozioCoreTests.MiddleTests']),
                # Each branch starts from main, which already holds the merged helper change.
                'test-body': (heavy.replace('{ 1 }', '{ 2 }').replace('Self.withFixture(), 1', 'Self.withFixture(), 2'),
                              ['RemozioCoreTests.HeavyTests']),
            }
            for branch, (text, expected) in cases.items():
                with self.subTest(branch=branch):
                    repository.git('switch', '--quiet', '-c', branch, 'main')
                    repository.write(core + 'HeavyTests.swift', text)
                    repository.commit(branch)
                    base, merge = repository.merge(branch)
                    paths = [name for name in JOBS.changed_paths(merge) if name != 'README.md']
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(JOBS.core_test_plan(paths, base, merge), ('selected', expected))

            # Shared support outside a test class that names the class could reach any test, so the suite runs in full.
            repository.git('switch', '--quiet', 'main')
            repository.write(core + 'Support.swift', 'func shared() -> Int { HeavyTests.withFixture() }\n')
            repository.write(core + 'UnrelatedTests.swift', unrelated.replace('{}', '{ _ = shared() }'))
            repository.commit('support')
            repository.git('switch', '--quiet', '-c', 'through-support', 'main')
            repository.write(core + 'HeavyTests.swift', heavy.replace('{ 1 }', '{ 3 }'))
            repository.commit('through-support')
            base, merge = repository.merge('through-support')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(JOBS.core_test_plan([core + 'HeavyTests.swift'], base, merge), ('full', []))

    def test_a_commit_that_is_not_a_merge_runs_everything_in_full(self):
        with tempfile.TemporaryDirectory() as directory, working_directory(directory):
            repository = GitRepository(directory)
            repository.write('android/A.kt', 'class A\n')
            repository.commit('base')
            output = Path(directory) / 'output'
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(JOBS.main(['--merge-commit', 'HEAD', '--github-output', str(output)]), 0)
            self.assertIn('::warning::', printed.getvalue())
            values = dict(line.split('=', 1) for line in output.read_text().splitlines())
            self.assertEqual({job: values[job] for job in JOBS.JOBS}, {job: 'true' for job in JOBS.JOBS})
            self.assertEqual((values['mac_core_mode'], values['mac_core_tests']), ('full', ''))
            self.assertEqual(values['mac_release'], 'true')

    def main_push(self, base):
        """The outputs, the run summary and the log of the selection for a push of HEAD to main."""
        with tempfile.TemporaryDirectory() as elsewhere:
            output, summary = Path(elsewhere, 'output'), Path(elsewhere, 'summary')
            with unittest.mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}), \
                    contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(JOBS.main(['--main-base', base, '--github-output', str(output)]), 0)
            values = dict(line.split('=', 1) for line in output.read_text().splitlines())
            return values, summary.read_text(), printed.getvalue()

    def assert_everything_runs(self, values):
        self.assertEqual({job: values[job] for job in JOBS.JOBS}, {job: 'true' for job in JOBS.JOBS})
        self.assertEqual((values['mac_core_mode'], values['mac_core_tests'], values['mac_release']), ('full', '', 'true'))

    def test_a_main_push_selects_from_everything_since_the_last_run_that_succeeded(self):
        with tempfile.TemporaryDirectory() as directory, working_directory(directory):
            repository = GitRepository(directory)

            def push(path, text='1\n'):
                repository.write(path, text)
                repository.commit(path)
                return repository.git('rev-parse', 'HEAD')

            succeeded = push('README.md')
            failed = push('macos/core/Sources/A.swift')
            push('android/A.kt')
            head = push('docs/a.md')

            # Several merges in one run: the jobs of all of them.
            values, summary, _ = self.main_push(succeeded)
            selected = {job for job in JOBS.JOBS if values[job] == 'true'}
            self.assertEqual(selected, {'mac', 'mac_experiments', 'mac_core', 'mac_interop', 'android'})
            # A pull request runs only the smoke classes and the Debug app for this change. Main runs everything there.
            self.assertEqual((values['mac_core_mode'], values['mac_core_tests'], values['mac_release']), ('full', '', 'true'))
            self.assertIn(succeeded, summary)
            self.assertIn('Skipped, because none of their inputs changed: linux-protocol, ios, kotlin, push-relay.', summary)

            # An earlier failed run is never the base: with it, the Mac jobs that failed there would not run again.
            values, _, _ = self.main_push(failed)
            self.assertEqual({job for job in JOBS.JOBS if values[job] == 'true'}, {'android'})

            # A change that no job reads skips them all; the Python checks have no selection.
            values, summary, _ = self.main_push(repository.git('rev-parse', 'HEAD^'))
            self.assertEqual({values[job] for job in JOBS.JOBS}, {'false'})
            for job in JOBS.WORKFLOW_JOBS:
                self.assertIn(job, summary)

            # No earlier run, a commit that is not there, the pushed commit itself, and a name in place of a commit.
            for base in ('', '0' * 40, head, 'main'):
                with self.subTest(base=base):
                    values, summary, printed = self.main_push(base)
                    self.assert_everything_runs(values)
                    self.assertIn('Every job runs in full: ', summary)
                    self.assertIn('::warning::', printed)

            # The workflow, the selection itself and shared build inputs run every job, as on a pull request.
            for path in ('.github/workflows/checks.yml', 'scripts/ci-pr-jobs.py', 'gradle.properties', 'protocol/vectors/a.json'):
                with self.subTest(path=path):
                    base = repository.git('rev-parse', 'HEAD')
                    push(path)
                    values, summary, _ = self.main_push(base)
                    self.assert_everything_runs(values)
                    self.assertIn('Skipped, because none of their inputs changed: none.', summary)

    def test_a_removed_core_test_still_runs_the_full_suite_on_main(self):
        # On a pull request this selects no test, so the job is skipped. On main a selected job never runs a part.
        with tempfile.TemporaryDirectory() as directory, working_directory(directory):
            repository = GitRepository(directory)
            name = 'macos/core/Tests/RemozioCoreTests/OldTests.swift'
            repository.write(name, 'import XCTest\n')
            repository.commit('base')
            base = repository.git('rev-parse', 'HEAD')
            repository.git('rm', '--quiet', name)
            repository.git('commit', '--quiet', '-m', 'remove')
            values, _, _ = self.main_push(base)
            self.assertEqual((values['mac_core'], values['mac_core_mode']), ('true', 'full'))

    def test_all_selects_every_job_and_the_full_suite(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(JOBS.main(['--all', '--github-output', str(output)]), 0)
            values = dict(line.split('=', 1) for line in output.read_text().splitlines())
            self.assertEqual(values['mac_core_mode'], 'full')
            self.assertEqual(values['mac_release'], 'true')
            self.assertTrue(all(values[job] == 'true' for job in JOBS.JOBS))


if __name__ == '__main__':
    unittest.main()
