# Dictionary Attack and PCR 7

Hardware anti-hammering and UEFI Secure Boot PCR 7 binding protect enrolled PINs even when an attacker has local keyboard or physical access.

---

## UEFI Secure Boot and PCR 7

When **Bind to Secure Boot (PCR 7)** (`bind_pcr7 = true`) is enabled:

- Sealing adds a `PolicyPCR` requirement locking unsealing to the live **SHA-256 PCR 7** bank in `/sys/class/tpm/tpm0/pcr-sha256/7`.
- UEFI Secure Boot measures firmware DB/DBX certificates, Secure Boot state, and signed bootloader components (shim/systemd-boot/GRUB/UKIs) into PCR 7 during early boot.
- If Secure Boot is turned off or a bootloader/dbx update alters PCR 7, the TPM **refuses to unseal the PIN cleanly** (`TPM_RC_POLICY_FAIL`) without erasing your Linux password — log in with your standard password and run **Change PIN** (`sudo tpm-pin-ctl change-pin`) to re-seal against the updated trusted PCR 7 measurement.

> [!NOTE]
> Toggling `bind_pcr7` updates `/etc/tpm-pin/config.conf`, but already-sealed `sealed.blob` files keep their old policy until re-sealed with `change-pin` or `enroll`. Both the GUI banner and `tpm-pin-ctl doctor` detect and flag this drift automatically.

---

## Multi-Boot PCR 7 Profiles

When you dual-boot or switch between multiple UEFI boot paths (for example, **Limine** vs **systemd-boot** for CachyOS EAC), each bootloader or signing chain can extend **SHA-256 PCR 7** to a different digest.

Secure PIN supports up to **8 authorized PCR 7 boot profiles** using **`TPM2_PolicyOR`**:

1. Boot into the new boot entry and either:
   - Click **Authorize Boot** in **Secure PIN Settings** (top mismatch banner, **PIN Status**, or **Security & TPM**), which authorizes the active boot alongside your existing boot profile(s) and re-seals in a single prompt, or
   - Run the single-step CLI command:
     ```bash
     sudo tpm-pin-ctl enroll --authorize-pcr7
     ```
     (Interactive `sudo tpm-pin-ctl enroll` also prompts to keep previous boot profile(s) automatically when a PCR 7 mismatch is detected.)
2. Use **Manage…** in **Security & TPM** (or `tpm-pin-ctl pcr7 list`, `sudo tpm-pin-ctl pcr7 add --digest <64-hex>`, `remove`, and `clear`) to inspect, copy, add custom digests, or prune retired boot profiles.
3. Re-sealing builds a `TPM2_PolicyOR` tree covering all listed PCR 7 digests (up to 8) + `PolicyAuthValue`, so PIN authentication continues working seamlessly across every authorized boot entry without weakening Secure Boot binding.

---

## Dictionary Attack Lockout

Because a numeric PIN has lower entropy than a long passphrase, **both** the TPM silicon and a synchronized software guard enforce strict retry caps:

1. **Hardware TPM DA Protection**: Enforced inside the TPM security processor across reboots (`Esys_DictionaryAttackParameters`).
2. **Per-User Software Guard (`da.state`)**: Tracks per-UID failed PIN attempts under `flock(2)` serialization in `/var/lib/tpm-pin/<uid>/da.state` using monotonic leaky-bucket `mtime` decay (failing closed on backward clock jumps).
3. **Reset Lockout**: Clicking **Reset Lockout** in **Security & TPM** or running `sudo tpm-pin-ctl da-reset` resets both the hardware TPM lockout counter (`Esys_DictionaryAttackLockReset`) and the per-user software counter.

---

## Tuning Max Attempts and Cooldowns

Three parameters govern anti-hammering (`da_max_tries`, `da_recovery_time`, `da_lockout_recovery`):

| Parameter | Default | Recommended | Meaning |
| :--- | :--- | :--- | :--- |
| **Max Failed Attempts** | `5` | `5` | Consecutive failed PIN guesses before lockout engages |
| **Attempt Cooldown** | `600` s (10 min) | `600` s | Time required for one failed attempt counter to decay naturally |
| **Lockout Recovery** | `86400` s (24 h) | `86400` s | Extended cooldown window once lockout has triggered |

After editing values in **Security & TPM**, click **Apply DA Policy** (or run `sudo tpm-pin-ctl da-config --max-tries ... --recovery-sec ... --lockout-recovery ...`) to persist to `config.conf` and program the TPM chip.

---

## Firmware Owner and Lockout Passwords

TPM 2.0 chips maintain separate authorization states reported by `tpm-pin-ctl status` and `doctor`:

- **Owner Hierarchy (`ownerAuthSet`)**: Needed only when creating or reading the primary SRK during `enroll`, `change-pin`, or `sync-keyring`. When clear (the common default), no password is needed. When set by firmware/BIOS, Secure PIN prompts for it securely over stdin (`--owner-auth-stdin`).
- **Lockout Hierarchy (`lockoutAuthSet`)**: Needed only for `da-config` and `da-reset`. Many laptops come from the factory with a firmware Lockout auth value set even though the Owner hierarchy is clear — normal login, unlock, and enrollment still work without it.
