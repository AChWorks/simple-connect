#!/usr/bin/env python3
"""Run only validation affected by the effective PR change; stage releases on demand."""
from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
MANAGER = "simple_connect.py"
INSTALLER = "install.sh"
MIRROR = "scripts/build-mirror-bundle.sh"
RELEASE = "scripts/build-release-assets.py"
PACKAGING_TESTS = {MIRROR: "test_mirror_bundle.py", RELEASE: "test_release_assets.py"}
SCOPE_TEST = "test_ci_scope.py"
METADATA = {"README.md", "AGENTS.md", ".gitignore", "achworks.yaml"}
MENU_LAYOUT = "test_host_keys.HostKeyTests.test_menu_layout"
PIN_LINE = re.compile(rb'^readonly MANAGER_SHA256="[a-f0-9]{64}"$', re.M)


@dataclass
class Plan:
    tests: set[str] = field(default_factory=set)
    syntax: set[str] = field(default_factory=set)
    package: bool = False
    mirror_regression: bool = False
    cases: set[str] = field(default_factory=set)
    discover: bool = False


def full_plan(tests: set[str]) -> Plan:
    return Plan(tests.copy(), {MANAGER, INSTALLER, MIRROR, RELEASE, "scripts/verify.py"},
                package=True, mirror_regression=True, discover=True)


def select(paths: set[str], tests: set[str], *, manager_change: str = "runtime",
           installer_pin_only: bool = False) -> Plan:
    plan = Plan()
    for path in paths:
        name = path.removeprefix("tests/")
        if path in METADATA or (path.startswith("docs/") and path.endswith(".md")):
            continue
        if path == MANAGER:
            # Runtime is deliberately a single coupled module; its relevant
            # CLI, identity, manager and PTY regressions share that module.
            if manager_change == "menu-copy":
                plan.cases.add(MENU_LAYOUT)
            elif manager_change != "formatting":
                plan.tests.update(tests - set(PACKAGING_TESTS.values()) - {SCOPE_TEST})
            plan.syntax.add(MANAGER)
            plan.package = True
        elif path == INSTALLER:
            if not installer_pin_only:
                plan.tests.add("test_bootstrap.py")
            plan.syntax.add(INSTALLER)
            plan.package = True
        elif path == ".github/workflows/manual.yml":
            # Staging workflow changes are not runtime changes; verify its
            # real output inputs without rerunning the unrelated test suite.
            plan.package = True
        elif path in {MIRROR, RELEASE}:
            plan.tests.add(PACKAGING_TESTS[path])
            plan.syntax.add(path)
            plan.package = True
            plan.mirror_regression |= path == MIRROR
        elif path == "tests/role_pty_fixture.py":
            plan.tests.add("test_role_pty.py")
        elif path == f"tests/{name}" and name in tests:
            plan.tests.add(name)
        else:
            # Unclassified paths, deleted tests, shared fixtures and CI
            # infrastructure can affect any group. Never silently skip them.
            return full_plan(tests)
    return plan


def menu_label(node: ast.expr) -> ast.expr | None:
    """Normalize only literal presentation expressions, never dynamic operands."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        if not node.value:
            # Optional suffixes commonly use an empty alternative. Keep
            # emptiness in the AST so it cannot mask a nonempty label change.
            return node
        if node.value.strip() and node.value.isprintable():
            return ast.Constant(value="<menu copy>")
    elif isinstance(node, ast.IfExp):
        body, other = menu_label(node.body), menu_label(node.orelse)
        if body is not None and other is not None:
            return ast.IfExp(test=node.test, body=body, orelse=other)
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = menu_label(node.left), menu_label(node.right)
        if left is not None and right is not None:
            return ast.BinOp(left=left, op=node.op, right=right)
    return None


def without_menu_copy(tree: ast.Module) -> str:
    # Only direct rendering statements in the existing menu loops qualify.
    # Calls in nested scopes, prompts, dispatch and security logic do not.
    for function in tree.body:
        if not isinstance(function, ast.FunctionDef) or function.name not in {"menu", "ssh_access_menu"}:
            continue
        for loop in function.body:
            if not isinstance(loop, ast.While):
                continue
            for node in loop.body:
                if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
                    continue
                call = node.value
                if isinstance(call.func, ast.Name):
                    index = {"menu_option": 1, "menu_group": 0}.get(call.func.id)
                    if index is not None and len(call.args) > index:
                        label = menu_label(call.args[index])
                        if label is not None:
                            call.args[index] = label
    return ast.dump(tree)


def classify_manager(before: bytes, after: bytes) -> str:
    # The executable's interpreter is part of the runtime contract even
    # though Python's AST treats the shebang as a comment.
    def shebang(data: bytes) -> bytes:
        first = data.split(b"\n", 1)[0]
        return first if first.startswith(b"#!") else b""
    if shebang(before) != shebang(after):
        return "runtime"
    try:
        old, new = (ast.parse(data, type_comments=True) for data in (before, after))
    except (SyntaxError, ValueError):
        return "runtime"
    if ast.dump(old) == ast.dump(new):
        return "formatting"
    if without_menu_copy(old) == without_menu_copy(new):
        return "menu-copy"
    return "runtime"


def pin_only(before: bytes, after: bytes) -> bool:
    old, n_old = PIN_LINE.subn(b"<manager pin>", before)
    new, n_new = PIN_LINE.subn(b"<manager pin>", after)
    return n_old == n_new == 1 and old == new


def regular_blob_pair(base: str, path: str, root: Path) -> tuple[bytes, bytes] | None:
    # A mode/type change, missing file or failed read cannot qualify for a
    # reduced content-only check. Compare committed bytes, never execute them.
    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", *args], cwd=root)
    try:
        old = git("ls-tree", base, "--", path).split()
        new = git("ls-tree", "HEAD", "--", path).split()
        if len(old) < 4 or len(new) < 4 or old[0] != new[0] or old[0] not in {b"100644", b"100755"}:
            return None
        return git("show", f"{base}:{path}"), git("show", f"HEAD:{path}")
    except subprocess.CalledProcessError:
        return None


def plan_for_base(base: str, tests: set[str], root: Path = ROOT) -> Plan:
    paths = changed_paths(base, root=root)
    manager = regular_blob_pair(base, MANAGER, root) if MANAGER in paths else None
    installer = regular_blob_pair(base, INSTALLER, root) if INSTALLER in paths else None
    return select(paths, tests,
                  manager_change=classify_manager(*manager) if manager else "runtime",
                  installer_pin_only=bool(installer and pin_only(*installer)))


def selected_names(plan: Plan) -> list[str]:
    modules = {PurePosixPath(name).with_suffix("").as_posix().replace("/", ".")
               for name in plan.tests}
    return sorted(modules | {case for case in plan.cases
                             if not any(case.startswith(module + ".") for module in modules)})


def test_inventory(root: Path = TESTS) -> set[str]:
    # Match the normal unittest package layout. Newly added test packages
    # participate in runtime selection instead of disappearing from the suite.
    return {p.relative_to(root).as_posix() for p in root.rglob("test_*.py")
            if p.is_file() and all((parent / "__init__.py").is_file()
                                   for parent in p.parents if parent != root
                                   and root in parent.parents)}


def changed_paths(base: str, head: str = "HEAD", root: Path = ROOT) -> set[str]:
    raw = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head, "--"], cwd=root
    )
    return {path.decode("utf-8", errors="surrogateescape") for path in raw.split(b"\0") if path}


def pr_base(root: Path = ROOT) -> str:
    # actions/checkout checks out GitHub's synthetic merge commit, not the
    # head branch. Its first parent is the exact base used for this check.
    parents = subprocess.check_output(
        ["git", "rev-list", "--parents", "-n", "1", "HEAD"], cwd=root, text=True
    ).split()
    if len(parents) != 3:
        raise SystemExit("Expected a PR merge commit with both parents; cannot select affected checks.")
    return parents[1]


def pr_paths(root: Path = ROOT) -> set[str]:
    return changed_paths(pr_base(root), root=root)


def local_base(base: str, root: Path = ROOT) -> str:
    # Local branch selection should not charge unrelated target-only changes
    # to the branch. Hosted PR validation still uses the actual merged tree.
    return subprocess.check_output(["git", "merge-base", base, "HEAD"], cwd=root, text=True).strip()


def run(*args: str, cwd: Path = ROOT) -> None:
    print("+", *args, flush=True)
    subprocess.run(args, cwd=cwd, check=True)


def verify_package(mirror_regression: bool) -> None:
    run("bash", MIRROR)
    mirror = ROOT / "dist/simple-connect-mirror"
    if mirror_regression:
        # Exercise the real shell builder's foreign-file rejection and cached
        # rebuild only when its behavior is affected (or on an explicit full run).
        before = {p.name: p.read_bytes() for p in mirror.iterdir()}
        foreign = mirror / ".ci-foreign-file"
        with foreign.open("xb") as handle:
            handle.write(b"not part of the distribution\n")
        try:
            rejected = subprocess.run(["bash", MIRROR], cwd=ROOT, check=False,
                                      capture_output=True, text=True)
            if rejected.returncode == 0 or "Unexpected mirror file:" not in rejected.stderr:
                raise SystemExit("Mirror did not reject the foreign file for the expected reason.")
            if foreign.read_bytes() != b"not part of the distribution\n":
                raise SystemExit("Mirror modified the foreign file.")
        finally:
            foreign.unlink(missing_ok=True)
        run("bash", MIRROR)
        if {p.name: p.read_bytes() for p in mirror.iterdir()} != before:
            raise SystemExit("Mirror rebuild changed verified payloads.")
    # The real wheel, checkout pins, flat bundle and manifest are verified by
    # the builders. Verify the delivered modes separately from their logic.
    expected = {".": 0o755, INSTALLER: 0o755, MANAGER: 0o755,
                "SHA256SUMS": 0o644, "sshuttle-2.0.0-py3-none-any.whl": 0o644}
    for name, mode in expected.items():
        path = mirror / name
        if path.stat().st_mode & 0o777 != mode:
            raise SystemExit(f"Unexpected distribution mode: {path}")
    # Deterministic ZIP reconstruction is covered by the packaging unit tests;
    # the real builder also validates its archive, pins and exact payload bytes.
    run(sys.executable, RELEASE)
    run("sha256sum", "-c", "simple-connect-mirror.zip.sha256", cwd=ROOT / "dist")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pr", action="store_true", help="select from the checked-out PR merge commit")
    mode.add_argument("--base", help="select committed branch changes from the merge base to HEAD")
    mode.add_argument("--full", action="store_true", help="run all checks")
    mode.add_argument("--release", action="store_true", help="build and verify release assets only")
    args = parser.parse_args()
    tests = test_inventory()
    if args.full:
        plan = full_plan(tests)
    elif args.release:
        plan = Plan(package=True)
    else:
        plan = plan_for_base(pr_base() if args.pr else local_base(args.base), tests)
    print(f"Validation scope: tests={sorted(plan.tests)}, syntax={sorted(plan.syntax)}, "
          f"cases={sorted(plan.cases)}, discover={plan.discover}, "
          f"package={plan.package}, mirror_regression={plan.mirror_regression}", flush=True)
    if not (plan.tests or plan.cases or plan.discover or plan.syntax or plan.package):
        print("Documentation/metadata only (or no effective change); no tests or artifacts needed.")
        return
    for path in sorted(plan.syntax):
        if path.endswith(".py"):
            run(sys.executable, "-m", "py_compile", path)
        elif path.endswith(".sh"):
            run("bash", "-n", path)
    if plan.discover:
        # Preserve canonical unittest discovery, including package subtrees.
        run(sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v")
    elif plan.tests or plan.cases:
        # A selected whole module supersedes individual cases in that module.
        run(sys.executable, "-m", "unittest", "-v", *selected_names(plan), cwd=TESTS)
    if plan.package:
        verify_package(plan.mirror_regression)


if __name__ == "__main__":
    main()
