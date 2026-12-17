# Installation and Setup

This page explains how to install **Secure PIN for Linux** (`tpm-pin`), choose a distro-native package or build from source, and enroll your first hardware-backed PIN.

---

## Supported Distributions and Requirements

- **Hardware**: TPM 2.0 chip (`/dev/tpmrm0` exposed by Linux `tpm_tis` / `tpm_crb` kernel driver — discrete SPI TPM, AMD PSP fTPM, Intel PTT, or Microsoft Pluton).
- **Core Runtime Dependencies**: `libtss2-esys` (`tpm2-tss`), OpenSSL 3 (`libcrypto`), Linux-PAM, Polkit, Python 3, PyGObject, GTK4, Libadwaita (`>= 1.5` recommended).
- **Optional Desktop Keyrings**: `gnome-keyring` (GNOME / COSMIC) or `kwallet-pam` (KDE Plasma 5/6).
- **Optional COSMIC Panel Applet**: Built with `cargo` + `libxkbcommon` + `wayland`.

---

## Building from Source or Native Packages

Clone the repository and use `build.sh`:

```bash
git clone https://github.com/SteaceP/secure-pin-for-linux.git
cd secure-pin-for-linux

# Run test suite (including isolated swtpm hardware emulation) + build Arch package
./build.sh -c -t --arch

# Install the generated Arch / CachyOS package
pkexec pacman -U dist/tpm-pin-1.0.14-1-x86_64.pkg.tar.zst
```

Other package targets:

```bash
# Debian / Ubuntu (.deb) + universal tarball
./build.sh -c -t --pkg

# Fedora / RHEL / openSUSE (.rpm)
./build.sh -c -t --rpm
```

CMake automatically builds `tpm-pin-cosmic-applet` alongside the C and GTK4 binaries whenever `BUILD_COSMIC_APPLET=ON` (default) and `cargo` is available.

---

## Recommended Hardened First-Time Setup

Before enrolling, set a strict policy in `/etc/tpm-pin/config.conf` (either in **Secure PIN Settings -> Security & TPM** or via `tpm-pin-ctl`):

```bash
sudo tpm-pin-ctl config set digits_only true
sudo tpm-pin-ctl config set min_length 6
sudo tpm-pin-ctl config set disallow_simple_pins true
sudo tpm-pin-ctl config set bind_pcr7 true

# Hardware anti-hammering: lock after 5 bad guesses, 10m attempt decay, 24h lockout recovery
sudo tpm-pin-ctl da-config --max-tries 5 --recovery-sec 600 --lockout-recovery 86400
```

Then enroll your PIN and enable system PAM integration:

```bash
sudo tpm-pin-ctl enroll
sudo tpm-pin-ctl pam enable
sudo tpm-pin-ctl doctor --strict
```

You can also do every step graphically from **Secure PIN Settings** (`tpm-pin-settings`).
