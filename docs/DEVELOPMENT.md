# Simple Connect — Development and release verification

For end-user setup, use the [README](../README.md). This document is for maintainers preparing source changes and releases. See the repository's [AGENTS.md](../AGENTS.md) for authoritative engineering, approval and host-safety rules.

## Components

- `simple_connect.py`: single standard-library Python manager; CLI/TTY menu, SSH configuration, systemd unit templates, guard, nftables ownership, setup/uninstall and the sshuttle argv.
- `install.sh`: minimal HTTPS bootstrap with an exact `MANAGER_SHA256` pin and the official `WHEEL_SHA256`.
- `scripts/build-mirror-bundle.sh`: creates the exact four-file mirror staging directory.
- `scripts/build-release-assets.py`: validates and generates a deterministic ZIP and SHA256 sidecar.
- `tests/`: hermetic test suite and disposable role-PTY fixtures. They do not simulate production Internet access.

Upstream sshuttle is **v2.0.0**, installed privately, with its original LGPL-2.1 license preserved in the wheel. The CLIENT supports Debian 13 amd64 and Python >=3.10, <4.0 on both sides of its SSH link. Changes to networking lifecycle require the repository's independent HIGH_ASSURANCE review before merge.

## Validation scope

When `simple_connect.py` changes, update `readonly MANAGER_SHA256` in `install.sh` in the same candidate. The pinned wheel digest must match the actual official distribution; never silently swap or repack it.

The required PR check `source-and-mirror` uses the actual GitHub merge commit's first-parent diff. It runs only the affected groups:

| Change | Validation |
| --- | --- |
| README, AGENTS, Markdown in docs, repository metadata | No tests, syntax checks or builds |
| Python comments/formatting in Manager, with identical AST and interpreter | Syntax and package integrity only; no runtime tests |
| Literal text in existing menu option/group calls, unchanged behavior | One menu layout regression (all roles, 40/80 columns), syntax and package integrity |
| Manager behavior | Runtime/CLI/SSH/PTY regression and actual package verification |
| Installer only | Bash syntax, installer wiring/pins and actual package verification; a manager hash-only update needs no installer behavior retest |
| Mirror or ZIP builder | Affected packaging tests, syntax and actual package; mirror rejection/rebuild only for mirror changes |
| Existing test modules / role PTY fixture only | Affected test modules |
| Manual release workflow only | Actual package verification |
| PR CI selector/workflow, shared/unknown paths or deleted tests | Full validation to avoid missing a dependency |

Mixed changes combine their checks without running a selected test twice. The manager is one shared Python module; behavioral changes remain coupled. The content classifier is intentionally narrow: it compares committed ASTs and file modes, preserves the interpreter, and recognizes only literal display text in direct menu rendering calls. Changes to dispatch, prompts, statuses, role conditions, tone, parameters or dynamic labels take the ordinary runtime path. Menu text still needs a cheap layout check because labels can overflow narrow terminals or obscure role/public-key distinctions. Changes to the rendering functions' behavior must retain full validation; the text-only path assumes those functions remain presentation-only. Exact installer/manager and wheel pins and package checks remain mandatory when executable source bytes change. Documentation-only PRs still receive the lightweight required status because GitHub branch protection uses a fixed check name. No automatic duplicate push run follows a normal PR merge. If target drift or an exceptional direct update invalidates the relevant PR evidence, run the affected/full checks on the new checkout rather than reusing stale results.

Local commands (committed branch changes from the common ancestor of the supplied base, or explicit full validation):

```bash
python3 scripts/verify.py --base origin/main
python3 scripts/verify.py --full
git diff --check
```

The local base mode is not a substitute for hosted merge-result validation and does not classify uncommitted changes. Keep independent test modules in the normal unittest discovery layout; shared helpers use their own files so changes can select their consumers. Run a single test module directly when developing it, e.g. `python3 -m unittest discover -s tests -p 'test_host_keys.py'`. Do not execute the privileged installer or real network lifecycle for changes unrelated to those behaviors; the existing isolated-host and independent review requirements still apply to privileged network changes.

## Build a candidate distribution

```bash
bash scripts/build-mirror-bundle.sh
python3 scripts/build-release-assets.py
(cd dist && sha256sum -c simple-connect-mirror.zip.sha256)
```

Expect an exact, flat four-file directory `dist/simple-connect-mirror/`, plus `dist/simple-connect-mirror.zip` and `dist/simple-connect-mirror.zip.sha256`. The builders verify manager/installer pins, original wheel license, exact contents and ZIP consistency; packaging regressions verify reproducibility. The `dist/` output directory is ignored by Git and must remain inside the checkout, never a symlink to an active web root. CI artifacts are **temporary**, not publicly available release downloads. Use the **Manual verification and release assets** workflow with `scope=release` on the exact intended commit to build and upload the two staging artifacts; `scope=full` runs full validation without uploading artifacts. Neither mode publishes a release or changes the mirror. The manual job has a distinct check name and cannot substitute for the required PR status.

To publish, verify the final Git commit and version, compare the release tag to that exact commit, upload the two verified release assets and check a fresh public download plus its checksum. Use a descriptive versioned GitHub release title; do not call a tag/release Stable merely because source tests passed. Owner production/release approval and applicable real-host acceptance are separate gates. Set `prerelease=false` only for an approved Stable release.

The owner HTTPS mirror is a **separate** delivery target: it requires the website administrator's authenticated upload of the exact four files and public HTTPS verification. Never pretend that publishing GitHub assets also updates `helpe.ir`.

## Release and field evidence

Use canonical GitHub objects rather than maintaining historical test narratives in the README:

- [Issue #2 — field/release acceptance and unresolved work](https://github.com/AChWorks/simple-connect/issues/2)
- [GitHub Releases](https://github.com/AChWorks/simple-connect/releases)
- [GitHub Actions](https://github.com/AChWorks/simple-connect/actions)

The source review establishes code-level assurance; a field test proves only the installed bytes, environment and actions actually observed. Do not treat a namespace test as a full guest reboot or a software version label as proof of deployment.
