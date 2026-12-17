# Healthcheck and Diagnostics

`tpm-pin-ctl doctor` (also available in **Secure PIN Settings -> Diagnostics**) performs a **15-point live system audit** with actionable remediation hints and a `--strict` mode for scripts or boot checks.

- **Unprivileged Mode (`tpm-pin-ctl doctor`)**: Checks sysfs hardware detection, `/dev/tpmrm0` permissions, per-user software DA guard, config integrity, setuid helper, live `dlopen()`/`dlsym()` on `pam_tpm_pin.so`, live PAM stack parsing, live systemd Polkit drop-in state, `sealed.blob` permissions, `sealed.meta` sync, live SHA-256 PCR 7 sysfs values, desktop keyring PAM modules, and COSMIC applet state.
- **Administrator Mode (`sudo tpm-pin-ctl doctor --strict` or Run as Admin)**: Additionally queries live TPM hardware DA counters, reads firmware hierarchy authorization flags (`ownerAuthSet`/`lockoutAuthSet`), and performs a **zero-DA-cost live `Esys_Load` test** of the user's `sealed.blob` against persistent SRK `0x81005450`.
- **Exit Codes & Automation**: Returns `0` when zero `fail` checks exist; with `--strict`, also returns `1` on any `warn`. Pass `--json` for structured output including `"remediation"`.

---

## Diagnostic Checks Reference

### tpm_device

Confirms a TPM 2.0 device is present in sysfs/device tree and reports manufacturer and architecture (Pluton, AMD PSP fTPM, Intel PTT, discrete TPM, or `swtpm`). Fails if TPM is disabled in BIOS/UEFI or kernel modules (`tpm_tis` / `tpm_crb`) are missing.

### tpm_device_perms

Verifies `/dev/tpmrm0` is mode `0660` (root-owned, not world-writable) and ensures no deprecated `/etc/udev/rules.d/70-tpm-pin.rules` override exists.

### tpm_da_lockout

Inspects the per-user software failure counter (`da.state`) and (as root) hardware TPM DA failure counters. Warns on any failed attempts; fails when locked out.

### config_integrity

Audits `/etc/tpm-pin/config.conf` using `lstat()` to ensure it is a root-owned regular file without group/world write bits, and warns if all PIN scopes are disabled while a user is enrolled.

### tpm_verify_helper

Verifies `/usr/lib/tpm-pin/tpm-pin-verify` (or distro libexec equivalent) exists as a root-owned regular file with setuid (`04755`) and world execute bits so screen lockers can validate PINs safely.

### pam_module

Locates `pam_tpm_pin.so`, checks `0755` root ownership, and executes a **live `dlopen()` + `dlsym()` probe** for all six PAM entrypoints (`pam_sm_authenticate`, `pam_sm_setcred`, `pam_sm_acct_mgmt`, `pam_sm_open_session`, `pam_sm_close_session`, `pam_sm_chauthtok`) to catch ABI or OpenSSL/`libtss2` mismatches early.

### pam_integration

Parses your distribution's live PAM stack files (`pam_manager_audit`):
- Confirms `pam_tpm_pin.so` runs **before** `pam_unix.so`.
- Verifies `open_err=ignore` is present to prevent lockouts if the module fails to load.
- Validates `[success=N]` / `sufficient` relative jump offsets.
- Confirms the passive `password` sync hook (`pam_sm_chauthtok`) and Arch `system-local-login` keyring hooks are intact.
- Offers a one-click **Repair PAM** button directly in Diagnostics if anything drifts.

### polkit_dropin

Verifies ownership/mode of `/usr/share/polkit-1/actions/io.github.securepin.policy`, ensures the systemd override is not masked to `/dev/null`, checks `PrivateDevices=no`, `DeviceAllow=/dev/tpmrm0`, and `ReadWritePaths` on disk, and invokes `systemctl show polkit-agent-helper@probe.service` to prove systemd has actually loaded the override.

### data_dir_perms

Checks `/var/lib/tpm-pin` is a real directory (not a symlink) owned by `root:root` without group or world write permissions (`0755`).

### blob_integrity

Audits `/var/lib/tpm-pin/<uid>/sealed.blob` permissions (`0600`, root-owned, non-symlink). When run as administrator (`pkexec`/`sudo`), unmarshals the sealed object and performs a **live zero-DA-cost `Esys_Load`** against persistent SRK `0x81005450` (or transient SRK fallback) to prove the TPM chip can load the sealed blob cleanly.

### enrollment_sync

Checks configuration consistency: detects stale keyring passwords after a `passwd` change (with a one-click **Sync Keyring** button), detects `bind_pcr7` or `pcr7_digests` config drift requiring PIN re-sealing, and warns if `enable_keyring_unlock = true` without a sealed login password.

### secure_boot_pcr7

Inspects UEFI SecureBoot efivar state, reads `/sys/class/tpm/tpm0/pcr-sha256/7`, and verifies that the active boot's SHA-256 PCR 7 digest matches the user's sealed TPM policy (supporting both single-boot `PolicyPCR` and multi-boot `PolicyOR` profiles). Reports a failure with one-click/one-command remediation if the active boot entry is not authorized.

### tpm_hierarchy_auth

When run as administrator, reports firmware `ownerAuthSet` and `lockoutAuthSet` status so you know ahead of time whether enrollment or DA reset will request a hierarchy password.

### keyring_pam

Checks whether `pam_gnome_keyring.so`, `pam_kwallet5.so`, or `pam_kwallet6.so` are installed when `enable_keyring_unlock` is enabled.

### cosmic_applet

Displayed automatically when COSMIC Desktop is active (`XDG_CURRENT_DESKTOP` contains `cosmic` or `/usr/bin/cosmic-panel` exists). Reports whether `tpm-pin-cosmic-applet` is installed and whether it is pinned to your COSMIC Panel configuration.
