# Settings Guide

**Secure PIN Settings** (`tpm-pin-settings`) is the native GTK4 / Libadwaita control center organized into three tabs: **PIN & Sign-in**, **Security & TPM**, and **Diagnostics**. Unprivileged status loads automatically; making system changes prompts via **Polkit (`pkexec`)**. Every group and setting includes a `ⓘ` information button with contextual help.

---

## Authentication Status

Displays real-time hardware and channel health at the top of the **PIN & Sign-in** tab:

- **TPM 2.0 Security Processor**: Confirms hardware presence, manufacturer (e.g. AMD PSP / Intel PTT / Microsoft Pluton), and whether `ownerAuthSet` is active in firmware.
- **Hardware Architecture**: Distinguishes discrete TPM (dTPM), firmware TPM (fTPM), or emulator (swtpm).
- **Bus Sniffing Protection**: Confirms salted AES-128-CFB parameter transit encryption is active on TPM exchanges.

---

## PIN Status and Actions

Shows enrollment state for the current user (`PIN configured and hardware-bound`, `PCR 7 Bound`, `Keyring Auto-Unlock`, or `Keyring Out of Sync`):

- **Test PIN**: Runs `verify` against the actual TPM hardware without modifying configuration.
- **Sync Keyring**: Re-seals your login password after changing it with `passwd` while keeping your existing PIN.
- **Set Up PIN / Change PIN**: Enrolls a new PIN or rotates your existing PIN (preserving any already-sealed keyring password without re-entering your login password).
- **Remove PIN**: Securely overwrites and deletes your sealed blob and metadata.

---

## Authentication Scope

Controls which local PAM workflows accept your TPM PIN. Entering your standard account password bypasses the TPM cleanly whenever it doesn't match the PIN policy format.

### Login Screen

Enables TPM PIN login at local display managers (GDM, SDDM, COSMIC Greeter / `greetd`, LightDM, `ly`) and local TTY console logins.

### Lock Screen

Enables unlocking active desktop sessions with your PIN via the setuid-root `/usr/lib/tpm-pin/tpm-pin-verify` helper so screen lockers never receive direct `/dev/tpmrm0` privileges or keyring secrets.

### Sudo and Terminal Elevation

Enables TPM PIN prompts for local `sudo`, `doas`, and `su` elevation in terminals. Remote SSH/VPN sessions are still strictly ignored.

### Polkit Graphical Prompts

Enables TPM PIN authentication inside `pkexec` and graphical desktop admin prompts, supported by `/etc/systemd/system/polkit-agent-helper@.service.d/50-tpm-pin.conf`.

### Auto-Unlock Desktop Keyring

When enabled at enrollment, seals your verified login password inside the TPM under AES-256-GCM. At local login, `pam_tpm_pin.so` unseals the password and hands it to `pam_gnome_keyring` / `pam_kwallet5` / `pam_kwallet6` so Wi-Fi credentials, SSH agents, and secrets unlock automatically.

---

## System PAM Integration

Toggles `pam_tpm_pin.so` across your distribution's PAM stack (`pam-auth-update` on Debian/Ubuntu, `authselect` on Fedora/RHEL, `/etc/pam.d/system-auth` & `system-local-login` on Arch Linux, or `common-auth`/`common-password` on openSUSE). Turning this off disables PIN sign-in globally without erasing enrolled user PINs.

---

## COSMIC Desktop Integration

Shown automatically when running on **System76 COSMIC** (or when `cosmic-panel` is installed):

- **Show Applet in COSMIC Panel**: Opt-in toggle that adds or removes `io.github.securepin.CosmicApplet` from `~/.config/cosmic/com.system76.CosmicPanel.Panel/v1/plugins_wings` cleanly. See [COSMIC Panel Applet](https://github.com/SteaceP/secure-pin-for-linux/wiki/COSMIC-Panel-Applet) for details.

---

## Enrolled Users

Lists local accounts that have an enrolled TPM PIN. Normal users see their own account; administrators can click **Load All Users** to inspect and remove PINs for any local user on the machine.

---

## PIN Complexity Policy

Located on the **Security & TPM** tab and stored in `/etc/tpm-pin/config.conf`:

### Digits-Only PIN

Restricts PINs strictly to ASCII digits `0–9`. Recommended so standard alphanumeric account passwords never accidentally match the PIN fast-path check and consume TPM lockout tries.

### Block Simple PINs

Rejects easily guessed patterns during enrollment and PIN rotation:
- All-identical digits (`111111`)
- Ascending or descending sequences (`123456`, `654321`)
- Short repeating cycles (`121212`, `123123`)

### Minimum and Maximum PIN Length

Configures minimum and maximum accepted byte lengths (`4–64`; recommended minimum `6` with `digits_only = true`, default maximum `32`). Inputs longer than `max_length` go directly to `pam_unix`.

---

## Dialogs and Hierarchy Passwords

- **TPM Owner Hierarchy Password**: Only appears if firmware has `ownerAuthSet = true`. Passed over stdin (`--owner-auth-stdin`) when sealing a new SRK/key.
- **TPM Lockout Hierarchy Password**: Only appears during DA policy updates or lockout resets if firmware has `lockoutAuthSet = true` (`--lockout-auth-stdin`).
- **Actionable Top Banner**: Alerts you automatically when PAM is disabled while enrolled, when `bind_pcr7` changed and needs `Change PIN`, when your login password changed (`Sync Keyring`), or when TPM DA lockout is active.
