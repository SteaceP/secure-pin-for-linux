# Security Architecture

Secure PIN for Linux follows a defense-in-depth design so that compromising an unprivileged user process or guessing PINs offline cannot extract secrets or bypass system authentication.

---

## TPM 2.0 Silicon Sealing and Persistent SRK

Unlike password hashes stored in `/etc/shadow`, a user PIN cannot be verified offline by reading the disk:

1. At enrollment, `tpm-pin-ctl` generates a **256-bit (32-byte) high-entropy random master key** inside memory.
2. It creates or validates a primary Storage Root Key (**SRK**) under the Owner hierarchy (`TPM2_RH_OWNER`) cached at persistent handle **`0x81005450`** (falling back cleanly to transient SRK creation if persistent NVRAM slots are full or unavailable).
3. It seals the 32-byte master key inside a TPM `TPM2_ALG_KEYEDHASH` object whose authorization policy digest is bound to:
   - The **SHA-256 PolicyAuthValue** derived from your PIN.
   - Optionally, the current **UEFI Secure Boot PCR 7** digest (`PolicyPCR`) when `bind_pcr7 = true`.
4. Only the sealed `TPM2B_PRIVATE` and `TPM2B_PUBLIC` objects leave the TPM and get written to `/var/lib/tpm-pin/<uid>/sealed.blob`. The raw PIN and unencrypted master key are scrubbed from RAM and **never touch disk**.

---

## Hardware Architecture

`tpm-pin` works identically across TPM 2.0 implementations exposed through `/dev/tpmrm0`:

- **Discrete TPM (dTPM)**: Dedicated hardware chip attached over SPI/LPC.
- **Firmware TPM (fTPM / Intel PTT / Microsoft Pluton)**: Isolated hardware security processor integrated inside modern AMD/Intel SoCs and firmware.
- **Software TPM (`swtpm`)**: Isolated socket-based TPM 2.0 emulator used strictly for the project's test suite via `TCTI=swtpm:...`.

---

## Bus Sniffing Protection

Discrete TPM chips communicate with the motherboard chipset over physical SPI or LPC traces that hardware probes can sniff if TPM authorization values are transmitted in plaintext.

Secure PIN enforces **salted AES-128-CFB parameter transit encryption** on all sensitive TPM sessions:
- Every `Esys_Create`, `Esys_Unseal`, and `Esys_StartAuthSession` sensitive exchange uses an ECDH-derived ephemeral session key (`TPM2_SE_HMAC` / `TPM2_SE_POLICY` with `TPMA_SESSION_ENCRYPT` and `TPMA_SESSION_DECRYPT`).
- Both input authorization secrets and unsealed output bytes are encrypted on the wire between CPU RAM and TPM silicon.

---

## Sealed Credential Blobs and AAD

Each enrolled user has three root-managed files under `/var/lib/tpm-pin/<uid>/`:

| File | Mode | Purpose |
| :--- | :--- | :--- |
| `sealed.blob` | `0600` (`root:root`) | Canonical libtss2-mu v2 serialized SRK/sealed key (`TPM2B_PRIVATE`, `TPM2B_PUBLIC`), PCR 7 flag, and optional AES-256-GCM encrypted login password |
| `sealed.meta` | `0644` (`root:root`) | Non-sensitive enrollment metadata (enrolled bit, PCR 7 bound bit, keyring-saved/stale flags) for unprivileged GUI/applet status queries |
| `da.state` | `0600` (`root:root`) | Synchronized per-user failure timestamp and counter with `flock(2)` locking and leaky-bucket mtime decay |

When `enable_keyring_unlock` is active, your login password (verified against local `/etc/shadow` where available) is encrypted with **AES-256-GCM** using the TPM-sealed 32-byte master key, binding both blob header metadata and the target **`uid`** into the GCM **Associated Authenticated Data (AAD)** so blobs cannot be transplanted between accounts or tampered with.

---

## Privilege Separation and Lockscreen Helper

Access to `/dev/tpmrm0` stays restricted strictly to `root` (`mode 0660`, no world-writable udev overrides):

- Unprivileged screen lockers (such as COSMIC Greeter/locker, `kscreenlocker`, `hyprlock`, `swaylock`) run inside unprivileged user sessions and **cannot** open `/dev/tpmrm0` directly.
- When `pam_tpm_pin.so` detects a non-root caller, it drops/executes the minimal setuid-root helper `/usr/lib/tpm-pin/tpm-pin-verify` (`04755`), passing the candidate PIN over a private pipe.
- Crucially, `tpm-pin-verify` **only validates the PIN** (returning exit status) and **never exposes any sealed keyring password** back to an unprivileged process.

---

## Remote PAM Rejection and Keyring Scoping

`pam_tpm_pin.so` inspects the PAM environment before prompting or touching the TPM:

1. **Local Services Only**: Network, remote desktop, SSH, cron, and autologin services (`sshd`, `dropbear`, `telnet`, `rsh`, `rlogin`, `crond`, `systemd-user`, `cockpit`, `xrdp`, `vnc`, `gdm-autologin`, or any non-local `PAM_RHOST`) are unconditionally rejected and return `PAM_IGNORE`.
2. **Scope Enforcement**: Local services are matched against `enable_login`, `enable_lockscreen`, `enable_sudo`, and `enable_polkit`.
3. **Keyring Scoping (`tpm_pin_service_uses_keyring`)**: Sealed login passwords are only unsealed and passed to `PAM_AUTHTOK` / `gkr_system_authtok` during login/greeter services — **never** during `sudo`, `su`, `doas`, `pkexec`, or unprivileged lockscreen sessions.

---

## Process and Binary Hardening

- Binaries link with **Full RELRO**, **`BIND_NOW`**, **PIE**, stack protector (`-fstack-protector-strong`), `_FORTIFY_SOURCE`, and non-executable stacks (`-Wl,-z,noexecstack`).
- `tpm-pin-ctl` and `tpm-pin-verify` disable core dumps (`PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`) and enforce `umask(0077)` before touching secrets.
- Configuration loading checks `lstat()` / `O_NOFOLLOW` + root ownership so symlink swaps cannot redirect system policy.
- Secret material in RAM is scrubbed using `OPENSSL_cleanse` / explicit volatile zeroing, and secrets passed to `pkexec` subcommands from the GUI use `stdin` (`--owner-auth-stdin`, `--lockout-auth-stdin`) instead of CLI arguments.
