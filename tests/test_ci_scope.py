"""Regression coverage for affected-change selection and safe Git diff semantics."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify

TESTS = verify.test_inventory(Path(__file__).parent)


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

    def test_manual_release_workflow_does_not_run_runtime_tests(self):
        self.assertEqual(verify.select({".github/workflows/manual.yml"}, TESTS),
                         verify.Plan(package=True))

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

    def test_formatting_and_menu_copy_keep_only_relevant_validation(self):
        source = b'''#!/usr/bin/env python3
def menu():
    while True:
        menu_group("SETUP")
        menu_option(3, "Configure" if role == "CLIENT" else "CLIENT only", tone="warn")
        menu_option(1, "Setup SERVER" + (" (other role)" if role == "CLIENT" else ""))
        if choice == "3":
            configure()
'''
        for replacement, kind in (
            (source + b"# developer comment\n", "formatting"),
            (source.replace(b'"Configure"', b'"Configure connection"'), "menu-copy"),
            (source.replace(b'"SETUP"', b'"INITIAL SETUP"'), "menu-copy"),
            (source.replace(b'" (other role)"', b'" (different role)"'), "menu-copy"),
            (source.replace(b'menu_option(3,', b'menu_option(5,'), "runtime"),
            (source.replace(b'tone="warn"', b'tone="good"'), "runtime"),
            (source.replace(b'role == "CLIENT"', b'role == "SERVER"'), "runtime"),
            (source.replace(b'choice == "3"', b'choice == "4"'), "runtime"),
            (source.replace(b'configure()', b'disconnect()'), "runtime"),
            (source.replace(b'"Configure"', b'build_label("Configure")'), "runtime"),
            (source.replace(b'"Configure"', b'"Configure\\nagain"'), "runtime"),
            (source.replace(b'python3', b'bash', 1), "runtime"),
            (source.replace(b'def menu():', b'def menu('), "runtime"),
        ):
            with self.subTest(kind=kind, replacement=replacement):
                self.assertEqual(verify.classify_python(source, replacement, menu_copy=True), kind)
        dynamic = source.replace(b'" (other role)"', b'dynamic_label()')
        self.assertEqual(verify.classify_python(dynamic, dynamic.replace(
            b'"Setup SERVER"', b'"Install SERVER"'), menu_copy=True), "runtime")

        paths = {"simple_connect.py", "install.sh"}
        self.assertEqual(verify.select(paths, TESTS, manager_change="formatting",
                                       installer_pin_only=True),
                         verify.Plan(syntax=paths, source_check=True))
        menu = verify.select(paths, TESTS, manager_change="menu-copy", installer_pin_only=True)
        self.assertEqual(verify.selected_names(menu), [verify.MENU_LAYOUT])
        self.assertTrue(menu.source_check)
        self.assertFalse(menu.package)
        self.assertEqual(verify.select({"install.sh"}, TESTS, installer_pin_only=True),
                         verify.Plan(syntax={"install.sh"}, source_check=True))
        mixed = verify.select(paths | {verify.RELEASE}, TESTS, manager_change="menu-copy",
                              installer_pin_only=True)
        self.assertTrue(mixed.package)
        self.assertFalse(mixed.source_check)
        menu.tests.add("test_host_keys.py")
        self.assertEqual(verify.selected_names(menu), ["test_host_keys"])

    def test_manager_pin_only_requires_exact_single_assignment(self):
        before = b'readonly MANAGER_SHA256="' + b"a" * 64 + b'"\necho hi\n'
        after = before.replace(b"a" * 64, b"b" * 64)
        self.assertTrue(verify.pin_only(before, after))
        self.assertFalse(verify.pin_only(before, after.replace(b"echo hi", b"echo bye")))
        self.assertFalse(verify.pin_only(before, after.replace(b"b" * 64, b"bad")))
        self.assertFalse(verify.pin_only(before + before, after + after))

    def test_nonfunctional_tool_and_test_changes_avoid_regression_runs(self):
        paths = {"scripts/verify.py", verify.RELEASE, "tests/test_cli.py", verify.MIRROR}
        result = verify.select(paths, TESTS, formatting=frozenset(paths))
        self.assertEqual(result, verify.Plan(syntax=paths))
        # Formatting classification is AST-based, not a broad string filter.
        before = b"def test_example():\n    assert True\n"
        self.assertEqual(verify.classify_python(before, before + b"# explanation\n"), "formatting")
        self.assertEqual(verify.classify_python(before, before.replace(b"True", b"False")), "runtime")
        shell = b"#!/usr/bin/env bash\n# old header\nprintf '%s' '# literal'\n"
        updated = shell.replace(b"old header", b"new header")
        self.assertEqual(verify.without_shell_header(shell), verify.without_shell_header(updated))
        changed = shell.replace(b"# literal", b"# different literal")
        self.assertNotEqual(verify.without_shell_header(shell), verify.without_shell_header(changed))
        heredoc = b"#!/usr/bin/env bash\ncat <<EOF\n# content\nEOF\n"
        self.assertNotEqual(verify.without_shell_header(heredoc),
                            verify.without_shell_header(heredoc.replace(b"content", b"changed")))
        self.assertNotEqual(verify.without_shell_header(shell),
                            verify.without_shell_header(shell.replace(b"env bash", b"env sh")))
        # A bare CR is not a shell line terminator. It must not cause an
        # executable line to disappear from the comparison.
        cr = b"#!/usr/bin/env bash\n# old\recho changed\necho stable\n"
        lf = cr.replace(b"\r", b"\n")
        self.assertNotEqual(verify.without_shell_header(cr), verify.without_shell_header(lf))


    def test_package_discovery_preserves_actual_initializer_and_load_tests_cases(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            tests = root / "tests"
            tests.mkdir()
            marker = root / "executed.txt"
            def test_source(class_name, value):
                return ("import unittest\nfrom pathlib import Path\n"
                        f"class {class_name}(unittest.TestCase):\n"
                        "    def test_case(self):\n"
                        f"        with Path({str(marker)!r}).open('a') as out:\n"
                        f"            out.write({value!r} + '\\n')\n")
            (tests / "testflat.py").write_text(test_source("FlatTests", "flat"))
            package = tests / "nested"
            package.mkdir()
            (package / "__init__.py").write_text(test_source("PackageTests", "initializer") +
                "def load_tests(loader, suite, pattern):\n"
                "    from . import extra_cases\n"
                "    suite.addTests(loader.loadTestsFromModule(extra_cases))\n"
                "    return suite\n")
            (package / "extra_cases.py").write_text(test_source("HookTests", "hook"))
            # Canonical discovery defers to load_tests; directly executing
            # every nested test_*.py module would run an unwanted case.
            (package / "test_feature.py").write_text(test_source("HiddenTests", "not selected"))
            standalone = tests / "standalone"
            standalone.mkdir()
            (standalone / "__init__.py").write_text(test_source("OnlyInitializer", "standalone"))
            modules = verify.test_inventory(tests)
            self.assertEqual(modules, {"testflat.py", "nested/__init__.py",
                                       "nested/test_feature.py", "standalone/__init__.py"})
            runtime = verify.select({"simple_connect.py"}, modules)
            self.assertTrue(runtime.discover)
            self.assertTrue(runtime.package)
            scoped = verify.select({"tests/nested/test_feature.py"}, modules)
            self.assertTrue(scoped.discover)
            self.assertFalse(scoped.package)
            self.assertTrue(verify.select({"tests/nested/__init__.py"}, modules).discover)
            self.assertTrue(verify.select({"tests/testflat.py"}, modules).discover)
            self.assertTrue(verify.select({"simple_connect.py"}, modules,
                                          manager_change="menu-copy").discover)
            self.assertEqual(verify.select({"README.md"}, modules), verify.Plan())
            self.assertEqual(verify.select({"tests/nested/__init__.py"}, modules,
                                          formatting=frozenset({"tests/nested/__init__.py"})),
                             verify.Plan(syntax={"tests/nested/__init__.py"}))
            # Execute the same test path as the verifier, not merely the names.
            for plan in (runtime, scoped):
                marker.unlink(missing_ok=True)
                verify.run_tests(plan, root)
                self.assertCountEqual(marker.read_text().splitlines(),
                                      ["flat", "initializer", "hook", "standalone"])

    def test_real_checkout_manager_copy_pin_and_local_base(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
            git("init", "-q", "-b", "main")
            git("config", "user.name", "CI scope fixture")
            git("config", "user.email", "fixture@example.invalid")
            manager = root / "simple_connect.py"
            installer = root / "install.sh"
            manager.write_text('def menu():\n    while True:\n        menu_option(1, "Start")\n')
            from hashlib import sha256
            def pin():
                installer.write_text('readonly MANAGER_SHA256="' +
                                     sha256(manager.read_bytes()).hexdigest() + '"\n')
            pin()
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            git("switch", "-qc", "copy")
            manager.write_text(manager.read_text().replace("Start", "Begin"))
            pin()
            git("commit", "-qam", "menu copy")
            plan = verify.plan_for_base(base, TESTS, root)
            self.assertEqual(verify.selected_names(plan), [verify.MENU_LAYOUT])
            self.assertTrue(plan.source_check)
            self.assertFalse(plan.package)
            git("switch", "-q", "main")
            (root / "unrelated.py").write_text("pass\n")
            git("add", ".")
            git("commit", "-qm", "independent base update")
            git("switch", "-q", "copy")
            self.assertEqual(verify.local_base("main", root), base)
            self.assertEqual(verify.plan_for_base(verify.local_base("main", root), TESTS, root), plan)
            git("update-index", "--chmod=+x", "simple_connect.py")
            git("commit", "-qm", "executable mode change")
            self.assertIsNone(verify.regular_blob_pair(base, "simple_connect.py", root))
            self.assertIn("test_manager.py", verify.plan_for_base(base, TESTS, root).tests)

    def test_working_tree_selection_includes_dirty_and_untracked_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
            git("init", "-q", "-b", "main")
            git("config", "user.name", "CI scope fixture")
            git("config", "user.email", "fixture@example.invalid")
            (root / "README.md").write_text("before\n")
            (root / "simple_connect.py").write_text("VALUE = True\n")
            (root / ".gitignore").write_text("dist/\n")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (root / "README.md").write_text("after\n")
            (root / "simple_connect.py").write_text("VALUE = True\n# comment\n")
            (root / "dist").mkdir()
            (root / "dist" / "generated.py").write_text("ignored\n")
            self.assertEqual(verify.changed_paths(base, root=root), set())
            self.assertEqual(verify.changed_paths(base, head=None, root=root),
                             {"README.md", "simple_connect.py"})
            self.assertEqual(verify.plan_for_base(base, TESTS, root, working_tree=True),
                             verify.Plan(syntax={"simple_connect.py"}, source_check=True))
            (root / "simple_connect.py").write_text("VALUE = False\n")
            self.assertIn("test_manager.py", verify.plan_for_base(
                base, TESTS, root, working_tree=True).tests)
            (root / "unknown.py").write_text("pass\n")
            self.assertEqual(verify.plan_for_base(base, TESTS, root, working_tree=True),
                             verify.full_plan(TESTS))
