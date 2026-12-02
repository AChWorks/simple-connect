#!/usr/bin/env python3
"""Run only validation affected by the effective PR change; stage releases on demand."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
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


@dataclass
class Plan:
    tests: set[str] = field(default_factory=set)
    syntax: set[str] = field(default_factory=set)
    package: bool = False
    mirror_regression: bool = False


def full_plan(tests: set[str]) -> Plan:
    return Plan(tests.copy(), {MANAGER, INSTALLER, MIRROR, RELEASE, "scripts/verify.py"},
                package=True, mirror_regression=True)


def select(paths: set[str], tests: set[str]) -> Plan:
    plan = Plan()
    for path in paths:
        name = PurePosixPath(path).name
        if path in METADATA or (path.startswith("docs/") and path.endswith(".md")):
            continue
        if path == MANAGER:
            # Runtime is deliberately a single coupled module; its relevant
            # CLI, identity, manager and PTY regressions share that module.
            plan.tests.update(tests - set(PACKAGING_TESTS.values()) - {SCOPE_TEST})
            plan.syntax.add(MANAGER)
            plan.package = True
        elif path == INSTALLER:
            plan.tests.add("test_bootstrap.py")
            plan.syntax.add(INSTALLER)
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


def changed_paths(base: str, head: str = "HEAD", root: Path = ROOT) -> set[str]:
    raw = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head, "--"], cwd=root
    )
    return {path.decode("utf-8", errors="surrogateescape") for path in raw.split(b"\0") if path}


def pr_paths(root: Path = ROOT) -> set[str]:
    # actions/checkout checks out GitHub's synthetic merge commit, not the
    # head branch. Its first parent is the exact base used for this check.
    parents = subprocess.check_output(
        ["git", "rev-list", "--parents", "-n", "1", "HEAD"], cwd=root, text=True
    ).split()
    if len(parents) != 3:
        raise SystemExit("Expected a PR merge commit with both parents; cannot select affected checks.")
    return changed_paths(parents[1], root=root)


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
    mode.add_argument("--base", help="select from this base commit to local HEAD")
    mode.add_argument("--full", action="store_true", help="run all checks")
    mode.add_argument("--release", action="store_true", help="build and verify release assets only")
    args = parser.parse_args()
    tests = {p.name for p in TESTS.glob("test_*.py")}
    if args.full:
        plan = full_plan(tests)
    elif args.release:
        plan = Plan(package=True)
    else:
        plan = select(pr_paths() if args.pr else changed_paths(args.base), tests)
    print(f"Validation scope: tests={sorted(plan.tests)}, syntax={sorted(plan.syntax)}, "
          f"package={plan.package}, mirror_regression={plan.mirror_regression}", flush=True)
    if not (plan.tests or plan.syntax or plan.package):
        print("Documentation/metadata only (or no effective change); no tests or artifacts needed.")
        return
    for path in sorted(plan.syntax):
        if path.endswith(".py"):
            run(sys.executable, "-m", "py_compile", path)
        elif path.endswith(".sh"):
            run("bash", "-n", path)
    if plan.tests:
        # One Python invocation, keeping the selected test modules together.
        run(sys.executable, "-m", "unittest", "-v",
            *(Path(name).stem for name in sorted(plan.tests)), cwd=TESTS)
    if plan.package:
        verify_package(plan.mirror_regression)


if __name__ == "__main__":
    main()
