# Secure PIN for Linux (`tpm-pin`) Wiki

Welcome to the official documentation for **Secure PIN for Linux** (`tpm-pin` v1.0.13) — a Windows Hello–style, hardware-backed PIN authentication system powered by **TPM 2.0**.

> [!WARNING]
> **System Authentication Integration**
> `tpm-pin` integrates into low-level Linux PAM authentication stacks. Test your enrollment with **Test PIN** (or `tpm-pin-ctl verify`) before relying on it for login, keep an alternative root/recovery method available, and leave standard password fallback enabled (`pam_unix.so try_first_pass`).

---

## What Secure PIN Does

- **Hardware-Rooted Secret Protection**: Generates a random 32-byte master key and seals it inside your motherboard or CPU TPM 2.0 chip under a persistent Primary Storage Root Key (`0x81005450`). Your raw PIN is never stored on disk.
- **Unified Login Prompt**: Presents `"PIN or Password: "` at local login screens, screen lockers, `sudo`/`doas`/`su`, and Polkit `pkexec` prompts. Entering your normal full password bypasses the TPM cleanly without consuming hardware lockout tries.
- **Hardware + Software Anti-Hammering**: Enforces TPM silicon Dictionary Attack lockout thresholds alongside a synchronized per-user leaky-bucket attempt guard.
- **UEFI Secure Boot PCR 7 Binding**: Optionally binds PIN unsealing to live SHA-256 PCR 7 measurements so tampered bootloaders or Secure Boot changes lock out PIN unlock cleanly.
- **Automatic Desktop Keyring Unlock**: Optionally encrypts your verified login password with AES-256-GCM under the TPM-sealed master key so GNOME Keyring, COSMIC Keyring, or KWallet unlocks at local boot login.
- **15-Point Deep Healthcheck & Optional COSMIC Panel Applet**: Audited end-to-end by `tpm-pin-ctl doctor --strict` and optionally surfaced live in the System76 COSMIC Panel.

---

## Documentation Index

| Page | Topics Covered |
| :--- | :--- |
| [Installation and Setup](https://github.com/SteaceP/secure-pin-for-linux/wiki/Installation-and-Setup) | Distro packages (Arch, Debian/Ubuntu, Fedora/RHEL, openSUSE, Flatpak), source builds, first PIN enrollment |
| [Security Architecture](https://github.com/SteaceP/secure-pin-for-linux/wiki/Security-Architecture) | Persistent SRK `0x81005450`, AES-128-CFB transit encryption, AES-256-GCM + AAD blobs, setuid helper isolation, remote PAM rejection |
| [Settings Guide](https://github.com/SteaceP/secure-pin-for-linux/wiki/Settings-Guide) | Complete walkthrough of every tab, switch, spinner, user manager, and modal dialog in `tpm-pin-settings` |
| [Dictionary Attack and PCR 7](https://github.com/SteaceP/secure-pin-for-linux/wiki/Dictionary-Attack-and-PCR7) | Secure Boot PCR 7 measurements, hardware DA counters, cooldown tuning, firmware Owner & Lockout passwords |
| [Healthcheck and Diagnostics](https://github.com/SteaceP/secure-pin-for-linux/wiki/Healthcheck-and-Diagnostics) | All 15 `tpm-pin-ctl doctor` checks, `--strict` automation mode, live `Esys_Load` probes, and remediation actions |
| [COSMIC Panel Applet](https://github.com/SteaceP/secure-pin-for-linux/wiki/COSMIC-Panel-Applet) | Enabling and using the native Rust/`libcosmic` top-panel indicator on System76 COSMIC |
| [CLI Reference](https://github.com/SteaceP/secure-pin-for-linux/wiki/CLI-Reference) | Full reference for `tpm-pin-ctl`, `tpm-pin-settings`, config keys, environment variables, and examples |
| [Troubleshooting](https://github.com/SteaceP/secure-pin-for-linux/wiki/Troubleshooting) | Recovery steps for keyring desync, BIOS updates, Polkit sandbox errors, lockouts, and PAM upgrades |

---

## Quick Start

```bash
# 1. Inspect hardware readiness and configuration
tpm-pin-ctl status

# 2. Configure recommended hardened policy (6+ digits, PCR 7 bound, 5 tries max)
sudo tpm-pin-ctl config set min_length 6
sudo tpm-pin-ctl config set digits_only true
sudo tpm-pin-ctl config set disallow_simple_pins true
sudo tpm-pin-ctl config set bind_pcr7 true

# 3. Enroll your PIN (prompts securely for login password if keyring auto-unlock is on)
sudo tpm-pin-ctl enroll

# 4. Enable system PAM integration + Polkit systemd drop-in
sudo tpm-pin-ctl pam enable

# 5. Verify everything end-to-end (including live TPM blob loading)
sudo tpm-pin-ctl doctor --strict
```
