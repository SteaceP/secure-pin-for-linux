# COSMIC Panel Applet

On **System76 COSMIC**, **Secure PIN for Linux** ships an optional native Rust/`libcosmic` Wayland panel applet (`tpm-pin-cosmic-applet`, desktop ID `io.github.securepin.CosmicApplet`).

It is **strictly opt-in** and never pins itself automatically.

---

## Enabling or Disabling the Applet

You can enable or remove it in two ways:

1. **Via Secure PIN Settings (Recommended)**:
   - Open **Secure PIN Settings** (`tpm-pin-settings`).
   - Scroll to **COSMIC Desktop -> Show Applet in COSMIC Panel** on the **PIN & Sign-in** tab and toggle the switch on or off.
   - Secure PIN Settings reads your COSMIC Panel RON configuration (`~/.config/cosmic/com.system76.CosmicPanel.Panel/v1/plugins_wings` or system defaults) and atomically inserts or removes `"io.github.securepin.CosmicApplet"` cleanly without corrupting existing applets.

2. **Via COSMIC Settings**:
   - Open **COSMIC Settings -> Desktop -> Panel -> Configure panel applets -> Add applet** and pick **Secure PIN**.

---

## Applet Indicators and Quick Actions

The panel button queries both `tpm-pin-ctl status --json` and `tpm-pin-ctl doctor --json` asynchronously (every 30 seconds and whenever you open the popup):

- **Healthy Icon (`io.github.securepin.Settings-symbolic`)**: TPM PIN is active, PAM is enabled, and `doctor` reports 0 warnings and 0 failures.
- **Warning Icon (`dialog-warning-symbolic`)**: PIN not enrolled yet, keyring password out of sync, `bind_pcr7` policy drift, or a `warn` check in `doctor`.
- **Alert Icon (`dialog-error-symbolic`)**: TPM missing, DA lockout active, enrolled PIN with PAM disabled, or a `fail` check in `doctor`.

Opening the popup shows:
- Enrollment state, PCR 7 binding, keyring readiness, hardware TPM type, and active authentication scopes (`Login • Lock • Sudo • Polkit`).
- Up to the top 3 health warnings/failures (prioritizing failures) along with **Fix** remediation hints.
- Direct quick-action buttons launching **Secure PIN Settings** straight into:
  - **Refresh Status & Health**
  - **Test PIN** (`--verify`)
  - **Sync Keyring Password** (`--sync-keyring`, shown automatically when stale)
  - **Change PIN** / **Set Up PIN** (`--setup`)
  - **Run Full Diagnostics** (`--diagnostics`)
  - **Open Secure PIN Settings**
