# Troubleshooting

Always start by running an elevated strict healthcheck — it diagnoses 15 subsystems and prints exact remediation commands:

```bash
sudo tpm-pin-ctl doctor --strict
```

---

## Keyring asks for password after changing Linux login password

- **Cause**: `pam_sm_chauthtok` detected a password change via `passwd` and marked the sealed keyring copy stale (`keyring_pwd_stale = true`).
- **Fix**: Click **Sync Keyring** in **Secure PIN Settings** (or the banner / COSMIC applet), or run:
  ```bash
  sudo tpm-pin-ctl sync-keyring
  ```

---

## PIN stops working after BIOS/UEFI, shim, or bootloader update

- **Cause**: `bind_pcr7 = true` is active and the update changed SHA-256 PCR 7 measurements (`TPM_RC_POLICY_FAIL`).
- **Fix**: Sign in using your standard account password (entering a non-PIN password bypasses TPM cleanly), then re-seal your master key to the new PCR 7 digest:
  ```bash
  sudo tpm-pin-ctl change-pin
  ```

---

## Polkit graphical prompts (pkexec) reject TPM PIN

- **Cause**: Stock `polkit-agent-helper@.service` sandboxing sets `PrivateDevices=yes` and read-only paths unless our systemd override drop-in is active and loaded.
- **Fix**:
  ```bash
  sudo tpm-pin-ctl pam enable
  sudo systemctl daemon-reload
  sudo tpm-pin-ctl doctor --strict
  ```

---

## Lockscreen does not accept PIN

- **Cause**: `enable_lockscreen` is disabled, or `/usr/lib/tpm-pin/tpm-pin-verify` lost root ownership or its `04755` setuid bit.
- **Fix**: Run `sudo tpm-pin-ctl doctor` to verify `tpm_verify_helper` and check `tpm-pin-ctl config get enable_lockscreen`.

---

## TPM Dictionary Attack lockout triggered

- **Fix**: Wait out the configured recovery cooldown, or reset immediately with your standard password / `sudo`:
  ```bash
  sudo tpm-pin-ctl da-reset
  ```
  If firmware has `lockoutAuthSet = true`, enter the firmware Lockout password when prompted (or pass `--lockout-auth-stdin`).

---

## COSMIC Panel applet not appearing after update or toggle

- Check `tpm-pin-ctl doctor` for `[PASS] COSMIC Panel Applet`.
- Confirm **COSMIC Desktop -> Show Applet in COSMIC Panel** is switched on in **Secure PIN Settings** (or add **Secure PIN** inside **COSMIC Settings -> Desktop -> Panel -> Configure panel applets**).
- If launching a new build after upgrading packages, log out and back into your COSMIC session if `cosmic-panel` cached old `.desktop` metadata.
