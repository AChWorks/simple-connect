# Simple Connect — engineering boundaries

## Scope and delivery

- Work within AChWorks/simple-connect. Other repositories, live hosts, SSH/network changes, production activation and mirror deployment require the applicable separate authorization.
- Keep the single standard-library Python manager, Bash bootstrap and small release builders; avoid speculative frameworks. Supported platform and operator contract: [README](README.md), [Operations](docs/OPERATIONS.md).
- Follow [Development](docs/DEVELOPMENT.md) for exact source/wheel pins, scoped validation, package verification and release staging. Use PR/CI for candidate truth, [Issue #2](https://github.com/AChWorks/simple-connect/issues/2) for unresolved field acceptance, and Releases for published artifacts. No chat-dependent state or speculative release claims.
- Preserve existing PR protection and `source-and-mirror`; no additional mandatory GitHub reviewer approvals without Owner authorization. Independent review remains separate. Privileged network code requires hermetic tests, disposable isolated-host regression and fresh author-separated HIGH_ASSURANCE review. Production rollout/recovery and publishing releases or the external mirror require their own explicit authorization.

## SSH identity and configuration

- Never choose a remote endpoint or create SSH users/passwords. Generate dedicated CLIENT keys only with explicit interactive consent; never overwrite or transmit private keys. Stage key pairs privately, publish via exclusive/no-overwrite links under a per-directory lock; reject partial/mismatched pairs and unsafe paths.
- Public-key enrollment is separate opt-in, using existing credentials, one validated public record and an independently pinned ED25519, ECDSA or RSA-SHA2 host identity, without changing remote SSH policy. RSA public key type `ssh-rsa` must negotiate SHA-2 signatures only. Do not claim a configured host key is offered by the listener. Root diagnostics may execute only verified root-owned, non-writable `/usr/sbin/sshd`, not a PATH-resolved substitute.
- Keep prompts and remote/password I/O outside lifecycle locks. Before locked configuration save, recheck DIRECT and initial bytes of all three SSH configuration files. Bind enrollment consent to the immutable saved revision, exact destination IP/user/port, local identity and verified host key; show destination and fingerprint before confirmation, reject stale consent at locked checkpoints, pass only the approved context and private staged public-key/known-hosts snapshots with restricted SSH configuration to ssh-copy-id. Never reload mutable configuration into granted consent.
- Never auto-ON during setup, configuration, enrollment or reboot. Headless errors remain nonzero; TTY input failures remain recoverable.

## Lifecycle and recovery

- Preserve management SSH, aaPanel, website reply paths and foreign firewall rules. Stop the process before claiming DIRECT or deleting an owned table. Unknown or unverified firewall ownership remains UNCERTAIN; never flush/reset firewall state.
- Confirmation requires a new non-local kernel-proven SSH socket absent from the activation baseline, within the same-boot CLOCK_BOOTTIME deadline. Do not trust editable SSH_CONNECTION.
- INSTALLING is never activated and retryable only with verified absent proxy/firewall state. UNCERTAIN remains fail-closed. Uninstall is monotonic, durably checkpointed and blocks concurrent lifecycle operations. Verify service/timer/nft and foreign-unit ownership before deletion; only tolerate missing role/state/executable/units after their proven completed phase. The verified manager can finish empty-directory cleanup; missing state alone does not prove safe teardown.
