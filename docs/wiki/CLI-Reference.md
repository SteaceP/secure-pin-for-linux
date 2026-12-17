# CLI Reference

Full manual pages are installed locally (`man tpm-pin-ctl`, `man tpm-pin-settings`, `man pam_tpm_pin`), alongside bash, zsh, and fish tab completions.

---

## tpm-pin-ctl Commands

| Command | Root? | Description |
| :--- | :--- | :--- |
| `tpm-pin-ctl status [--json] [--user <user>]` | Optional | Hardware, enrollment, PCR 7, keyring, PAM, scopes, and DA state |
| `tpm-pin-ctl enroll [--user <user>] [--authorize-pcr7] [--owner-auth-stdin]` | Yes | Seal a new master key and PIN (and login password if keyring unlock is on); `--authorize-pcr7` keeps prior boot PCR 7 profile(s) |
| `tpm-pin-ctl change-pin [--user <user>] [--owner-auth-stdin]` | Yes | Verify current PIN and rotate to a new PIN (preserves sealed keyring password) |
| `tpm-pin-ctl sync-keyring [--user <user>] [--owner-auth-stdin]` | Yes | Verify PIN + new login password after a `passwd` change and re-seal |
| `tpm-pin-ctl verify [--user <user>]` | If `/dev/tpmrm0` root-only | Live TPM PIN unseal verification test |
| `tpm-pin-ctl remove [--user <user>]` | Yes | Securely overwrite and delete user sealed credentials |
| `tpm-pin-ctl list [--json]` | Optional | List enrolled user(s); root lists all users, user lists self |
| `tpm-pin-ctl doctor [--json] [--strict] [--user <user>]` | Optional | Run 15 healthchecks (adds live `Esys_Load` + hardware DA counters as root); `--strict` fails on warnings |
| `tpm-pin-ctl pam <enable \| disable [--uninstall] \| status>` | Yes (except `status`) | Manage distro PAM stack integration & Polkit drop-in |
| `tpm-pin-ctl pcr7 <list \| status \| add [--digest <64-hex>] \| remove <idx\|hex> \| clear>` | Yes (except `list`/`status`) | Inspect or manage multi-boot SHA-256 PCR 7 profiles (`PolicyOR`, up to 8) |
| `tpm-pin-ctl da-reset [--lockout-auth-stdin]` | Yes | Reset hardware TPM and per-user DA lockout counters |
| `tpm-pin-ctl da-config --max-tries <n> --recovery-sec <s> [--lockout-recovery <s>] [--lockout-auth-stdin]` | Yes | Persist DA limits and program TPM hardware registers |
| `tpm-pin-ctl config list [--json]` | No | Show all settings in `/etc/tpm-pin/config.conf` |
| `tpm-pin-ctl config get <key>` | No | Print one setting value |
| `tpm-pin-ctl config set <key> <value>` | Yes | Atomically update `/etc/tpm-pin/config.conf` |

---

## tpm-pin-settings Options

```text
tpm-pin-settings [--diagnostics] [--verify] [--sync-keyring] [--setup] [--pcr7] [-V|--version] [-h|--help]
```

Keyboard shortcuts inside the app:
- `Ctrl+R` / `F5` — Refresh status (and re-run Diagnostics if viewing the Diagnostics tab)
- `Ctrl+D` — Jump to Diagnostics and run health checks
- `F1` — Open GitHub Wiki documentation

---

## Configuration Keys

Stored in `/etc/tpm-pin/config.conf` (root-owned, mode `0644`):

- `digits_only` (bool, default `true`)
- `min_length`, `max_length` (int `4–64`, defaults `4`, `32`)
- `disallow_simple_pins` (bool, default `true`)
- `enable_login`, `enable_lockscreen`, `enable_sudo`, `enable_polkit`, `enable_keyring_unlock` (bool, defaults `true`)
- `bind_pcr7` (bool, default `false` — recommended `true` on UEFI Secure Boot)
- `pcr7_digests` (comma-separated 64-hex SHA-256 PCR 7 digests, up to 8, default empty)
- `da_max_tries`, `da_recovery_time`, `da_lockout_recovery` (int, defaults `5`, `600`, `86400`)
- `tcti_name` (string, optional TCTI override)
- `data_dir` (string, default `/var/lib/tpm-pin`)
