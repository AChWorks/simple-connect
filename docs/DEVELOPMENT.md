# Simple Connect — development and release verification

For user setup see [README](../README.md); [AGENTS](../AGENTS.md) owns engineering, approval and host-safety rules.

## Components

- `simple_connect.py`: standard-library manager, CLI, SSH, lifecycle, systemd and nftables.
- `install.sh`: SHA256-pinned HTTPS bootstrap.
- `scripts/build-mirror-bundle.sh`: exact four-file mirror staging directory.
- `scripts/build-release-assets.py`: source contract verification and deterministic ZIP/sidecar.
- `scripts/verify.py`: common scoped validation entry point.
- `tests/`: hermetic regressions and disposable role-PTY fixtures, not production network acceptance.

## Validation scope

Update `readonly MANAGER_SHA256` in `install.sh` in the same candidate whenever Manager bytes change. Preserve the verified upstream sshuttle 2.0.0 wheel, digest and LGPL-2.1 license.

| Change | Validation |
| --- | --- |
| README, AGENTS, Markdown docs and non-runtime repository metadata | No tests, syntax checks or builds |
| AST/interpreter/mode-identical Manager comments/formatting | Syntax and source pins only |
| Literal text in existing menu rendering calls, unchanged behavior | One layout regression (roles, 40/80 columns), syntax and source pins |
| Manager behavior | Coupled runtime/CLI/SSH/PTY tests and actual package |
| Installer | Syntax, wiring/pins and actual package; hash-only or leading header comments use source checks without functional tests/build |
| Mirror or ZIP builder | Affected packaging tests, syntax and actual package; mirror rejection/rebuild only for mirror changes |
| Existing test modules / role PTY fixture | Affected modules |
| AST-identical Python tools/tests or proven Mirror Builder header comments | Syntax only |
| Manual release workflow only | Actual package |
| PR CI selector/workflow, shared/unknown paths or deleted tests | Full validation |

Mixed scopes are deduplicated. The Manager remains coupled. The narrow content classifier proves AST/interpreter/mode equivalence or changes to literal menu rendering text without changing dispatch, conditions or tone. Status/error messages, prompts, dynamic labels and ambiguous shell changes retain ordinary affected validation. Source-only checks verify version metadata and matching manager/wheel pins; they reuse unchanged wheel/build evidence, not a new artifact. Full builds verify actual wheel/license and independently inspect the produced ZIP entry list, payloads against the staged mirror, integrity and checksum without rebuilding it. PR checks upload no artifacts.

The existing required `source-and-mirror` status still runs for documentation-only PRs. CI prints the exact merge base and result tree. Before integration compare current effective merge inputs to that evidence; reuse it when relevant inputs match and rerun affected checks when drift invalidates it. Protection is not in strict up-to-date mode: a green status alone does not prove a newer merge result. Normal merges do not duplicate PR validation; exceptional direct updates require their own affected validation.

Local development (includes dirty and new non-ignored Working Tree files):

```bash
python3 scripts/verify.py --base origin/main
python3 scripts/verify.py --full
python3 -m unittest discover -s tests -p 'test_host_keys.py'
```

Local scope uses the common ancestor; hosted CI validates the actual merge result. Keep tests in standard unittest discovery layout and separate shared helpers for explicit consumer selection. If discoverable test packages exist, a selected test run uses canonical discovery to preserve package initializer tests and load_tests hooks; this does not trigger extra builds. Successful suite output is summarized; failure diagnostics are retained. Use disposable fixtures instead of touching live networking for unrelated changes.

## Build and stage distribution

```bash
python3 scripts/verify.py --release
```

Expect `dist/simple-connect-mirror/` (exact four files), `dist/simple-connect-mirror.zip` and `dist/simple-connect-mirror.zip.sha256`. Keep output checkout-local, never symlinked into a live web root. The **Manual verification and release assets** workflow on the intended commit uses `scope=release` to upload two temporary staging artifacts or `scope=full` to validate without uploads. Neither publishes a release or updates the mirror. Its job name is separate from the required PR status.

For an authorized release, match manager VERSION and final tag/commit, upload verified ZIP and checksum, then verify a fresh public download and checksum. Stable classification is an explicit Owner decision, not inferred from source tests; field rollout/acceptance is separate. The owner HTTPS mirror requires separate authorized authenticated upload of the exact four files and public HTTPS verification; GitHub release publication does not deploy it.

## Authoritative evidence

- [Issue #2 — unresolved field/mirror acceptance](https://github.com/AChWorks/simple-connect/issues/2)
- [GitHub Releases](https://github.com/AChWorks/simple-connect/releases)
- [GitHub Actions](https://github.com/AChWorks/simple-connect/actions)

Source review is code-level assurance. Field evidence is specific to installed bytes, environment and observed actions; an isolated test is not a physical-host acceptance result.
