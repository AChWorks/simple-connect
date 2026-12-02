"""Regression coverage for affected-change selection and safe Git diff semantics."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify

TESTS = {p.name for p in Path(__file__).parent.glob("test_*.py")}


class ScopeTests(unittest.TestCase):
    def test_docs_and_metadata_do_no_validation(self):
        for paths in (set(), {"README.md"}, {"docs/DEVELOPMENT.md", "AGENTS.md"},
                      {"achworks.yaml", ".gitignore", "docs/new/guide.md"}):
            with self.subTest(paths=paths):
                self.assertEqual(verify.select(paths, TESTS), verify.Plan())

    def test_installer_does_not_run_unrelated_manager_tests(self):
        self.assertEqual(verify.select({"install.sh"}, TESTS),
                         verify.Plan({"test_bootstrap.py"}, {"install.sh"}, True))

    def test_manager_runs_coupled_runtime_and_real_package_only(self):
        result = verify.select({"simple_connect.py", "install.sh", "README.md"}, TESTS)
        self.assertEqual(result.tests, TESTS - {"test_release_assets.py", "test_mirror_bundle.py", "test_ci_scope.py"})
        self.assertEqual(result.syntax, {"simple_connect.py", "install.sh"})
        self.assertTrue(result.package)
        self.assertFalse(result.mirror_regression)

    def test_packaging_changes_do_not_run_manager_regressions(self):
        for path, module, mirror in ((verify.MIRROR, "test_mirror_bundle.py", True),
                                     (verify.RELEASE, "test_release_assets.py", False)):
            with self.subTest(path=path):
                self.assertEqual(verify.select({path}, TESTS),
                                 verify.Plan({module}, {path}, True, mirror))

    def test_test_only_changes_select_the_affected_modules(self):
        self.assertEqual(verify.select({"tests/test_cli.py", "tests/role_pty_fixture.py"}, TESTS),
                         verify.Plan({"test_cli.py", "test_role_pty.py"}))
        self.assertEqual(verify.select({"tests/test_release_assets.py"}, TESTS),
                         verify.Plan({"test_release_assets.py"}))

    def test_mixed_change_unions_affected_groups(self):
        result = verify.select({"simple_connect.py", verify.RELEASE, "docs/OPERATIONS.md"}, TESTS)
        self.assertEqual(result.tests, TESTS - {"test_ci_scope.py", "test_mirror_bundle.py"})
        self.assertTrue(result.package)

    def test_unknown_shared_or_deleted_paths_get_full_validation(self):
        for path in (".github/workflows/verify.yml", "scripts/verify.py", "tests/shared.py",
                     "tests/test_removed.py", "docs/example.sh", "new.py"):
            with self.subTest(path=path):
                self.assertEqual(verify.select({path}, TESTS), verify.full_plan(TESTS))

    def test_git_diff_includes_deletion_and_both_sides_of_rename(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
            git("init", "-q")
            git("config", "user.name", "CI scope fixture")
            git("config", "user.email", "fixture@example.invalid")
            (root / "source.py").write_text("pass\n")
            (root / "README.md").write_text("old\n")
            git("add", ".")
            git("commit", "-qm", "base")
            (root / "docs").mkdir()
            git("mv", "source.py", "docs/source.md")
            (root / "README.md").unlink()
            git("add", "-A")
            git("commit", "-qm", "rename and delete")
            self.assertEqual(verify.changed_paths("HEAD^", root=root),
                             {"source.py", "docs/source.md", "README.md"})
            self.assertEqual(verify.select(verify.changed_paths("HEAD^", root=root), TESTS),
                             verify.full_plan(TESTS))

    def test_shallow_pr_merge_uses_effective_base_not_branch_fork(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            source.mkdir()
            def git(*args, cwd=source):
                subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)
            git("init", "-q", "-b", "main")
            git("config", "user.name", "CI scope fixture")
            git("config", "user.email", "fixture@example.invalid")
            (source / "README.md").write_text("old\n")
            (source / "simple_connect.py").write_text("original = True\n")
            git("add", ".")
            git("commit", "-qm", "base")
            git("switch", "-qc", "docs")
            (source / "README.md").write_text("new\n")
            git("commit", "-qam", "documentation only")
            with self.assertRaisesRegex(SystemExit, "Expected a PR merge commit"):
                verify.pr_paths(root=source)
            git("switch", "-q", "main")
            (source / "simple_connect.py").write_text("original = False\n")
            git("commit", "-qam", "independent base change")
            git("merge", "--no-ff", "-qm", "synthetic PR merge", "docs")
            checkout = Path(directory) / "checkout"
            git("clone", "-q", "--depth", "2", "--branch", "main",
                source.as_uri(), str(checkout))
            self.assertEqual(verify.pr_paths(root=checkout), {"README.md"})
            self.assertEqual(verify.select(verify.pr_paths(root=checkout), TESTS),
                             verify.Plan())
