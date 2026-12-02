# Simple Connect — engineering and safety boundaries

## Scope and delivery

- Single repo owner: AChWorks/simple-connect. Do not modify Server Connect or SSH/host networks from this project without exact separate authorization.
- Keep this utility intentionally small: one Python standard-library manager, one verified Bash bootstrap, small mirror/release packaging scripts, direct upstream sshuttle. No speculative core/provider framework.
- The selected target is Debian 13 amd64, systemd and nftables; do not silently claim other Linux/IPv6/container support.

## SSH and network safety

- Never select a remote endpoint or create SSH users/passwords. Dedicated CLIENT-side SSH private keys may be generated only by explicit interactive operator confirmation, never overwritten or transmitted. Public-key enrollment is separately opt-in, uses an independently pinned host key, existing remote credentials and no remote SSH-policy changes. Pin SSH host identity out-of-band.
- SSH tunnel service defaults OFF after reboot. Preserve existing SSH, aaPanel and website reply paths; support only owned nftables cleanup and independent recovery. Ambiguous ownership must be surfaced, never flush/firewall-reset.

## Build and integration

- Updating simple_connect.py requires updating the exact pinned MANAGER_SHA256 in install.sh in the **same candidate**. The fixed HTTPS mirror is https://helpe.ir/simple-connect/ and may be selected using --mirror. The wheel's immutable upstream digest must be validated for original and independent mirror.
- Run hermetic tests, real disposable isolated-host regression and a fresh author-separated HIGH_ASSURANCE independent review before merging privileged network code. Real hosting installation/activation needs a separate explicit rollout and recovery approval.
- Prepare release ZIP and independent SHA256 sidecar using scripts/build-release-assets.py after creating the exact four-file verified mirror folder. Match VERSION, bootstrap manager pin, eventual tag and tests. A CI artifact is temporary: never tag/publish a GitHub Release or deploy the owner HTTPS mirror without the relevant explicit Owner authorization.

- Owner-approved main protection: Pull Request and the required `source-and-mirror` status, zero GitHub approving reviewers. The status runs only affected validation; pure documentation/metadata changes need no tests or package build. Do not repeat successful checks after normal PR integration when the effective change and relevant target inputs are unchanged. Use manual validation when evidence is invalidated; see [development workflow](docs/DEVELOPMENT.md#validation-scope). Always recheck effective branch policy before merge; the user-mediated independent review gate for privileged networking remains separate. Do not add mandatory GitHub Reviewer approvals without explicit Owner instruction.

## Configuration and enrollment contracts

- Source/PR/CI are truth for candidate state; README documents user-facing usage, release status and truthful limitations. No chat-dependent state or speculative release claims.
- Keep interactive wizard I/O outside manager locks; at final locked save recheck DIRECT and the initial contents of all three SSH configuration files to reject concurrent stale writes.
- Create dedicated key pairs in a private staging directory using exclusive/no-overwrite links and a per-directory generation lock; never publish extra or mismatched public keys. The shell-based ssh-copy-id helper accepts only trusted, safely constrained paths and a single validated public key record.
- Enrollment consent must carry an immutable saved configuration revision, exact destination/IP/user/port, local identity and the out-of-band-verified selected ED25519, ECDSA or RSA-SHA2 host key from the configuring operator's locked commit. The RSA known_hosts public key type is ssh-rsa, but connection signature negotiation MUST be rsa-sha2-512/256, never legacy RSA-SHA1.
- SERVER fingerprint display must not imply that a configured file is offered on the actual SSH listener. Read-only server diagnostics must only execute a verified root-owned, non-writable /usr/sbin/sshd, never one resolved from a caller-controlled PATH.
- Show the full destination and fingerprint before confirmation; reject stale consent at locked checkpoints and pass only the approved fixed context, private temporary public-key/known-hosts snapshot and restricted SSH configuration to ssh-copy-id. Never reload mutable shared configuration into already-granted consent. Never hold the manager lifecycle lock across user prompts or remote/password I/O.
- Never auto-ON during install, configuration or key enrollment. Headless CLI errors must remain nonzero; TTY/menu input failures must remain recoverable.

## Lifecycle and recovery

- A stopped process is a prerequisite to claiming DIRECT or deleting an owned firewall table. Early tables without a persisted exact hash are UNKNOWN/UNCERTAIN, even if they resemble the upstream sshuttle rules. Preserve the operator's network ownership.
- Fresh SSH confirmation requires a post-activation SSH kernel-socket identity absent from the saved post-activation baseline, a non-local peer, and same-boot CLOCK_BOOTTIME deadline. Never use editable SSH_CONNECTION for the proof.
- INSTALLING means never activated and may be retried only with verified no-proxy/no-firewall state; UNCERTAIN remains fail-closed. Uninstall has a durable, monotonic phase checkpoint and blocks concurrent lifecycle operations. Resume must tolerate deliberately deleted role/state/executable and missing unit files only after the proven completed phase; verify service/timer/nft and foreign-unit ownership before deleting more. The final empty-directory window can be completed by the verified manager. Never treat missing state alone as proof of safe teardown.
