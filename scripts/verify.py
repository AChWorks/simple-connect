#!/usr/bin/env python3
"""Run only validation affected by the effective PR change; stage releases on demand."""
from __future__ import annotations

import argparse
import ast
from hashlib import sha256
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import os
import re
import stat
import subprocess
import sys
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
MANAGER = "simple_connect.py"
INSTALLER = "install.sh"
MIRROR = "scripts/build-mirror-bundle.sh"
RELEASE = "scripts/build-release-assets.py"
RELEASE_ENTRIES = (INSTALLER, MANAGER, "sshuttle-2.0.0-py3-none-any.whl", "SHA256SUMS")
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
    source_check: bool = False


def full_plan(tests: set[str]) -> Plan:
    return Plan(tests.copy(), {MANAGER, INSTALLER, MIRROR, RELEASE, "scripts/verify.py"},
                package=True, mirror_regression=True, discover=True)


def select(paths: set[str], tests: set[str], *, manager_change: str = "runtime",
           installer_pin_only: bool = False, formatting: frozenset[str] = frozenset()) -> Plan:
    plan = Plan()
    for path in paths:
        name = path.removeprefix("tests/")
        if path in METADATA or (path.startswith("docs/") and path.endswith(".md")):
            continue
        if path in formatting:
            plan.syntax.add(path)
        elif path == MANAGER:
            # Runtime is deliberately a single coupled module; its relevant
            # CLI, identity, manager and PTY regressions share that module.
            if manager_change == "menu-copy":
                plan.cases.add(MENU_LAYOUT)
                plan.source_check = True
            elif manager_change == "formatting":
                plan.source_check = True
            else:
                plan.tests.update(tests - set(PACKAGING_TESTS.values()) - {SCOPE_TEST})
                plan.package = True
            plan.syntax.add(MANAGER)
        elif path == INSTALLER:
            if installer_pin_only:
                plan.source_check = True
            else:
                plan.tests.add("test_bootstrap.py")
                plan.package = True
            plan.syntax.add(INSTALLER)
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
    # Package __init__ tests and load_tests hooks can define or select
    # arbitrary suites. Do not replace their discovery semantics with
    # individual module names. This widens only an already-required test run.
    if (plan.tests or plan.cases) and any(name.endswith("/__init__.py") for name in tests):
        plan.discover = True
    # A full package build already includes the source contract check.
    plan.source_check &= not plan.package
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


def classify_python(before: bytes, after: bytes, *, menu_copy: bool = False) -> str:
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
    if menu_copy and without_menu_copy(old) == without_menu_copy(new):
        return "menu-copy"
    return "runtime"


def pin_only(before: bytes, after: bytes) -> bool:
    old, n_old = PIN_LINE.subn(b"<manager pin>", before)
    new, n_new = PIN_LINE.subn(b"<manager pin>", after)
    return n_old == n_new == 1 and old == new


def regular_blob_pair(base: str, path: str, root: Path,
                      *, working_tree: bool = False) -> tuple[bytes, bytes] | None:
    # Changed file types/modes, missing files and failed reads cannot qualify
    # for reduced content-only checks. Never execute the compared inputs.
    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", *args], cwd=root)
    try:
        old = git("ls-tree", base, "--", path).split()
        if len(old) < 4 or old[0] not in {b"100644", b"100755"}:
            return None
        if working_tree:
            target = root / path
            mode = target.lstat().st_mode
            if not stat.S_ISREG(mode):
                return None
            expected_mode = b"100755" if mode & stat.S_IXUSR else b"100644"
            if old[0] != expected_mode:
                return None
            after = target.read_bytes()
        else:
            new = git("ls-tree", "HEAD", "--", path).split()
            if len(new) < 4 or old[0] != new[0]:
                return None
            after = git("show", f"HEAD:{path}")
        return git("show", f"{base}:{path}"), after
    except (OSError, subprocess.CalledProcessError):
        return None


def without_shell_header(data: bytes) -> bytes:
    """Ignore only leading comments/blank lines after an unchanged shebang.

    Do not try to recognize arbitrary shell comments: heredocs, continuations
    and quoted multiline data can make a line starting with # executable data.
    """
    # Bash uses LF, not Python's broader splitlines() separators. A
    # carriage return or other control byte must never disappear here.
    lines = data.split(b"\n")
    if not lines[0].startswith(b"#!"):
        return data
    start = 1
    for line in lines[1:]:
        if (not re.fullmatch(rb"[ \t]*(?:#[^\r\n]*)?", line)
                or line.rstrip(b" \t").endswith(b"\\")):
            break
        start += 1
    return b"\n".join([lines[0], *lines[start:]])


def plan_for_base(base: str, tests: set[str], root: Path = ROOT,
                  *, working_tree: bool = False) -> Plan:
    paths = changed_paths(base, head=None if working_tree else "HEAD", root=root)
    python_paths = {MANAGER, RELEASE, "scripts/verify.py", "tests/role_pty_fixture.py"}
    python_paths.update(f"tests/{name}" for name in tests)
    formatting = set()
    manager_change = "runtime"
    installer_pin_only = False
    for path in paths & (python_paths | {INSTALLER, MIRROR}):
        pair = regular_blob_pair(base, path, root, working_tree=working_tree)
        if pair is None:
            continue
        if path == MANAGER:
            manager_change = classify_python(*pair, menu_copy=True)
        elif path in python_paths:
            if classify_python(*pair) == "formatting":
                formatting.add(path)
        else:
            before, after = map(without_shell_header, pair)
            if path == INSTALLER:
                installer_pin_only = pin_only(before, after)
            elif before == after:
                formatting.add(path)
    return select(paths, tests, manager_change=manager_change,
                  installer_pin_only=installer_pin_only, formatting=frozenset(formatting))


def selected_names(plan: Plan) -> list[str]:
    modules = {PurePosixPath(name).with_suffix("").as_posix().replace("/", ".")
               for name in plan.tests}
    return sorted(modules | {case for case in plan.cases
                             if not any(case.startswith(module + ".") for module in modules)})


def test_inventory(root: Path = TESTS) -> set[str]:
    # Include package initializers even if the package has no test*.py
    # modules. Canonical discovery imports them and honors load_tests.
    candidates = set(root.rglob("test*.py")) | set(root.rglob("__init__.py"))
    return {p.relative_to(root).as_posix() for p in candidates
            if p.is_file() and p != root / "__init__.py"
            and (p.name == "__init__.py" or re.fullmatch(r"test\w*\.py", p.name))
            and all((parent / "__init__.py").is_file()
                    for parent in p.parents if parent != root and root in parent.parents)}


def changed_paths(base: str, head: str | None = "HEAD", root: Path = ROOT) -> set[str]:
    args = ["git", "diff", "--name-only", "--no-renames", "-z", base]
    if head is not None:
        args.append(head)
    raw = subprocess.check_output([*args, "--"], cwd=root)
    if head is None:
        # Local validation includes uncommitted and new non-ignored files.
        raw += subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=root)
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
    subprocess.run(args, cwd=cwd, check=True,
                   env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})


def run_tests(plan: Plan, root: Path = ROOT) -> None:
    if plan.discover:
        run(sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q", "-b", cwd=root)
    elif plan.tests or plan.cases:
        run(sys.executable, "-m", "unittest", "-q", "-b", *selected_names(plan), cwd=root / "tests")


def verify_release_archive(dist: Path) -> None:
    """Independently inspect actual CLI output, not the builder's assertions."""
    mirror = dist / "simple-connect-mirror"
    path = dist / "simple-connect-mirror.zip"
    if {p.name for p in mirror.iterdir()} != set(RELEASE_ENTRIES):
        raise SystemExit("Unexpected staged mirror entry set.")
    with ZipFile(path) as archive:
        if archive.namelist() != list(RELEASE_ENTRIES):
            raise SystemExit("Release ZIP entry list differs from the distribution contract.")
        corrupt = archive.testzip()
        if corrupt is not None:
            raise SystemExit(f"Release ZIP integrity check failed: {corrupt}")
        for name in RELEASE_ENTRIES:
            if archive.read(name) != (mirror / name).read_bytes():
                raise SystemExit(f"Release ZIP payload differs from staged mirror: {name}")
    expected_sidecar = f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
    if (dist / (path.name + ".sha256")).read_text(encoding="ascii") != expected_sidecar:
        raise SystemExit("Release ZIP checksum sidecar does not match actual archive.")
    print("[OK] Independent release ZIP entry list, payloads, integrity and SHA256 sidecar.", flush=True)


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
    # Reuse one real ZIP build. Independently verify its correspondence to
    # the staged mirror and checksum; the builder must not self-certify.
    run("sha256sum", "-c", "SHA256SUMS", cwd=mirror)
    run(sys.executable, RELEASE)
    verify_release_archive(ROOT / "dist")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pr", action="store_true", help="select from the checked-out PR merge commit")
    mode.add_argument("--base", help="select local changes (including uncommitted files) from the merge base")
    mode.add_argument("--full", action="store_true", help="run all checks")
    mode.add_argument("--release", action="store_true", help="build and verify release assets only")
    args = parser.parse_args()
    tests = test_inventory()
    if args.full:
        plan = full_plan(tests)
    elif args.release:
        plan = Plan(package=True)
    elif args.pr:
        base = pr_base()
        tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT,
                                       text=True).strip()
        print(f"PR merge result: base={base} tree={tree}", flush=True)
        plan = plan_for_base(base, tests)
    else:
        base = local_base(args.base)
        print(f"Local working tree (not committed evidence): base={base}", flush=True)
        plan = plan_for_base(base, tests, working_tree=True)
    print(f"Validation scope: tests={sorted(plan.tests)}, syntax={sorted(plan.syntax)}, "
          f"cases={sorted(plan.cases)}, discover={plan.discover}, "
          f"source_check={plan.source_check}, package={plan.package}, "
          f"mirror_regression={plan.mirror_regression}", flush=True)
    if not (plan.tests or plan.cases or plan.discover or plan.syntax or plan.package or plan.source_check):
        print("Documentation/metadata only (or no effective change); no tests or artifacts needed.")
        return
    for path in sorted(plan.syntax):
        if path.endswith(".py"):
            print(f"+ compile {path}", flush=True)
            data = (ROOT / path).read_bytes()
            if path == MANAGER:
                # Cheap grammar check for the existing supported Python
                # floor; the hosted runtime test is still on its actual version.
                ast.parse(data, filename=path, feature_version=(3, 10))
            compile(data, path, "exec", dont_inherit=True)
        elif path.endswith(".sh"):
            run("bash", "-n", path)
    run_tests(plan)
    if plan.package:
        verify_package(plan.mirror_regression)
    elif plan.source_check:
        run(sys.executable, RELEASE, "--check-source")


if __name__ == "__main__":
    main()
