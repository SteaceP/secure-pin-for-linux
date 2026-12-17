use serde::Deserialize;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub const CTL_CANDIDATES: &[&str] = &["/usr/bin/tpm-pin-ctl", "/usr/local/bin/tpm-pin-ctl"];
pub const SETTINGS_CANDIDATES: &[&str] = &[
    "/usr/bin/tpm-pin-settings",
    "/usr/local/bin/tpm-pin-settings",
];

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct CtlStatus {
    pub version: String,
    pub tpm_present: bool,
    pub tpm_accessible: bool,
    pub tpm_manufacturer: String,
    pub hardware_type: String,
    pub user: String,
    pub uid: u32,
    pub is_enrolled: bool,
    pub pcr7_bound: bool,
    pub bind_pcr7: bool,
    pub is_locked_out: bool,
    pub failed_tries: u32,
    pub max_tries: u32,
    pub keyring_pwd_saved: bool,
    pub keyring_pwd_stale: bool,
    pub pam_enabled: bool,
    pub secure_boot_state: i32,
    pub pcr7_checked: bool,
    pub pcr7_populated: bool,
    pub pcr7_match_checked: bool,
    pub pcr7_matches: bool,
    pub pcr7_sealed_count: u32,
    pub pcr7_config_count: u32,
    pub pcr7_current: String,
    pub enable_login: bool,
    pub enable_lockscreen: bool,
    pub enable_sudo: bool,
    pub enable_polkit: bool,
    pub enable_keyring_unlock: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct DoctorCheck {
    pub id: String,
    pub title: String,
    pub status: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct DoctorReport {
    pub ok: bool,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthLevel {
    Healthy,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct AppletSnapshot {
    pub level: HealthLevel,
    pub icon_name: &'static str,
    pub headline: String,
    pub subheadline: String,
    pub health_summary: String,
    pub scopes_summary: String,
    pub is_enrolled: bool,
    pub keyring_stale: bool,
    pub pcr7_mismatch: bool,
    pub issues: Vec<DoctorCheck>,
}

impl Default for AppletSnapshot {
    fn default() -> Self {
        Self {
            level: HealthLevel::Warning,
            icon_name: "io.github.securepin.Settings-symbolic",
            headline: "Checking TPM PIN…".to_string(),
            subheadline: "Querying tpm-pin-ctl".to_string(),
            health_summary: "Running diagnostics…".to_string(),
            scopes_summary: String::new(),
            is_enrolled: false,
            keyring_stale: false,
            pcr7_mismatch: false,
            issues: Vec::new(),
        }
    }
}

pub fn resolve_safe_binary(candidates: &[&str]) -> Option<PathBuf> {
    for raw in candidates {
        let p = Path::new(raw);
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            let mode = meta.mode();
            if meta.is_file() && meta.uid() == 0 && (mode & 0o022) == 0 && (mode & 0o111) != 0 {
                return Some(p.to_path_buf());
            }
        }
    }
    None
}

async fn run_ctl_json(ctl: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(ctl);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let fut = cmd.output();
    let out = tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| "tpm-pin-ctl timed out".to_string())?
        .map_err(|e| format!("Failed to run tpm-pin-ctl: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if stdout.trim_start().starts_with('{') {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("Unexpected output (exit {:?})", out.status.code())
        } else {
            stderr
        })
    }
}

pub fn build_snapshot(status: &CtlStatus, doctor: &DoctorReport) -> AppletSnapshot {
    let mut issues: Vec<DoctorCheck> = doctor
        .checks
        .iter()
        .filter(|c| c.status == "fail" || c.status == "warn")
        .cloned()
        .collect();
    issues.sort_by_key(|c| if c.status == "fail" { 0 } else { 1 });

    let pcr7_mismatch =
        status.is_enrolled && status.pcr7_bound && status.pcr7_match_checked && !status.pcr7_matches;

    let mut level = HealthLevel::Healthy;
    if !status.tpm_present
        || status.is_locked_out
        || pcr7_mismatch
        || doctor.fail > 0
        || (status.is_enrolled && !status.pam_enabled)
    {
        level = HealthLevel::Error;
    } else if doctor.warn > 0
        || !status.is_enrolled
        || status.keyring_pwd_stale
        || (status.bind_pcr7 != status.pcr7_bound)
    {
        level = HealthLevel::Warning;
    }

    let icon_name = match level {
        HealthLevel::Healthy => "io.github.securepin.Settings-symbolic",
        HealthLevel::Warning => "dialog-warning-symbolic",
        HealthLevel::Error => "dialog-error-symbolic",
    };

    let headline = if !status.tpm_present {
        "No TPM 2.0 Detected".to_string()
    } else if status.is_locked_out {
        format!("PIN Locked Out ({}/{})", status.failed_tries, status.max_tries)
    } else if !status.is_enrolled {
        format!("PIN Not Enrolled ({})", status.user)
    } else if pcr7_mismatch {
        "Secure Boot PCR 7 Mismatch".to_string()
    } else if !status.pam_enabled {
        "PAM Integration Disabled".to_string()
    } else if status.keyring_pwd_stale {
        "Keyring Out of Sync".to_string()
    } else {
        format!("TPM PIN Active ({})", status.user)
    };

    let mut sub_parts = Vec::new();
    if status.is_enrolled {
        sub_parts.push(if pcr7_mismatch {
            "PCR 7 Mismatch".to_string()
        } else if status.pcr7_bound && status.pcr7_sealed_count > 1 {
            format!("PCR 7 Bound ({} boots)", status.pcr7_sealed_count)
        } else if status.pcr7_bound {
            "PCR 7 Bound".to_string()
        } else {
            "PCR 7 Off".to_string()
        });
        if status.keyring_pwd_saved {
            sub_parts.push(if status.keyring_pwd_stale {
                "Keyring Stale".to_string()
            } else {
                "Keyring Ready".to_string()
            });
        }
    }
    if !status.hardware_type.is_empty() {
        sub_parts.push(status.hardware_type.clone());
    }
    let subheadline = if sub_parts.is_empty() {
        "Secure PIN for Linux".to_string()
    } else {
        sub_parts.join(" • ")
    };

    let health_summary = if doctor.fail > 0 {
        format!(
            "{} failure{}, {} warning{}, {} passed",
            doctor.fail,
            if doctor.fail == 1 { "" } else { "s" },
            doctor.warn,
            if doctor.warn == 1 { "" } else { "s" },
            doctor.pass
        )
    } else if doctor.warn > 0 {
        format!(
            "Healthy with {} warning{} ({} passed)",
            doctor.warn,
            if doctor.warn == 1 { "" } else { "s" },
            doctor.pass
        )
    } else {
        format!("All Systems Healthy ({} passed)", doctor.pass)
    };

    let mut scopes = Vec::new();
    if status.enable_login {
        scopes.push("Login");
    }
    if status.enable_lockscreen {
        scopes.push("Lock");
    }
    if status.enable_sudo {
        scopes.push("Sudo");
    }
    if status.enable_polkit {
        scopes.push("Polkit");
    }
    let scopes_summary = if scopes.is_empty() {
        "Scopes: None".to_string()
    } else {
        format!("Scopes: {}", scopes.join(" • "))
    };

    issues.truncate(3);

    AppletSnapshot {
        level,
        icon_name,
        headline,
        subheadline,
        health_summary,
        scopes_summary,
        is_enrolled: status.is_enrolled,
        keyring_stale: status.keyring_pwd_stale,
        pcr7_mismatch,
        issues,
    }
}

pub async fn fetch_snapshot() -> AppletSnapshot {
    let Some(ctl) = resolve_safe_binary(CTL_CANDIDATES) else {
        return AppletSnapshot {
            level: HealthLevel::Error,
            icon_name: "dialog-error-symbolic",
            headline: "tpm-pin-ctl Not Installed".to_string(),
            subheadline: "Expected /usr/bin/tpm-pin-ctl".to_string(),
            health_summary: "Install tpm-pin system package".to_string(),
            scopes_summary: String::new(),
            is_enrolled: false,
            keyring_stale: false,
            pcr7_mismatch: false,
            issues: Vec::new(),
        };
    };

    let (st_res, doc_res) = tokio::join!(
        run_ctl_json(&ctl, &["status", "--json"]),
        run_ctl_json(&ctl, &["doctor", "--json"]),
    );

    let status: CtlStatus = match st_res {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(err) => {
            return AppletSnapshot {
                level: HealthLevel::Error,
                icon_name: "dialog-error-symbolic",
                headline: "Status Query Failed".to_string(),
                subheadline: err,
                health_summary: "Unable to query tpm-pin-ctl".to_string(),
                scopes_summary: String::new(),
                is_enrolled: false,
                keyring_stale: false,
                pcr7_mismatch: false,
                issues: Vec::new(),
            };
        }
    };

    let doctor: DoctorReport = match doc_res {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => DoctorReport::default(),
    };

    build_snapshot(&status, &doctor)
}

pub fn spawn_settings(arg: Option<&str>) {
    let Some(bin) = resolve_safe_binary(SETTINGS_CANDIDATES) else {
        return;
    };
    let mut cmd = std::process::Command::new(bin);
    if let Some(flag) = arg {
        cmd.arg(flag);
    }
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_healthy_when_enrolled_and_clean() {
        let st = CtlStatus {
            tpm_present: true,
            user: "steace".into(),
            is_enrolled: true,
            pcr7_bound: true,
            bind_pcr7: true,
            keyring_pwd_saved: true,
            pam_enabled: true,
            enable_login: true,
            enable_lockscreen: true,
            enable_sudo: true,
            enable_polkit: true,
            ..Default::default()
        };
        let doc = DoctorReport {
            ok: true,
            pass: 13,
            warn: 0,
            fail: 0,
            checks: vec![],
        };
        let snap = build_snapshot(&st, &doc);
        assert_eq!(snap.level, HealthLevel::Healthy);
        assert_eq!(snap.icon_name, "io.github.securepin.Settings-symbolic");
        assert_eq!(snap.headline, "TPM PIN Active (steace)");
        assert_eq!(snap.health_summary, "All Systems Healthy (13 passed)");
        assert_eq!(snap.scopes_summary, "Scopes: Login • Lock • Sudo • Polkit");
    }

    #[test]
    fn snapshot_error_on_lockout_and_prioritizes_failures() {
        let st = CtlStatus {
            tpm_present: true,
            user: "steace".into(),
            is_enrolled: true,
            is_locked_out: true,
            failed_tries: 5,
            max_tries: 5,
            pam_enabled: true,
            ..Default::default()
        };
        let doc = DoctorReport {
            ok: false,
            pass: 10,
            warn: 1,
            fail: 1,
            checks: vec![
                DoctorCheck {
                    id: "w1".into(),
                    title: "Warn Check".into(),
                    status: "warn".into(),
                    detail: "warn detail".into(),
                    remediation: String::new(),
                },
                DoctorCheck {
                    id: "f1".into(),
                    title: "Fail Check".into(),
                    status: "fail".into(),
                    detail: "fail detail".into(),
                    remediation: "Fix it".into(),
                },
            ],
        };
        let snap = build_snapshot(&st, &doc);
        assert_eq!(snap.level, HealthLevel::Error);
        assert_eq!(snap.icon_name, "dialog-error-symbolic");
        assert_eq!(snap.issues.len(), 2);
        assert_eq!(snap.issues[0].status, "fail");
    }

    #[test]
    fn snapshot_error_on_pcr7_mismatch_and_multiboot_label() {
        let mismatch_st = CtlStatus {
            tpm_present: true,
            user: "steace".into(),
            is_enrolled: true,
            pcr7_bound: true,
            bind_pcr7: true,
            pcr7_match_checked: true,
            pcr7_matches: false,
            pcr7_sealed_count: 2,
            pam_enabled: true,
            ..Default::default()
        };
        let doc = DoctorReport {
            ok: false,
            pass: 13,
            warn: 0,
            fail: 1,
            checks: vec![],
        };
        let snap = build_snapshot(&mismatch_st, &doc);
        assert_eq!(snap.level, HealthLevel::Error);
        assert_eq!(snap.icon_name, "dialog-error-symbolic");
        assert_eq!(snap.headline, "Secure Boot PCR 7 Mismatch");
        assert!(snap.subheadline.contains("PCR 7 Mismatch"));
        assert!(snap.pcr7_mismatch);

        let multi_ok_st = CtlStatus {
            pcr7_matches: true,
            ..mismatch_st
        };
        let ok_doc = DoctorReport {
            ok: true,
            pass: 14,
            warn: 0,
            fail: 0,
            checks: vec![],
        };
        let snap_ok = build_snapshot(&multi_ok_st, &ok_doc);
        assert_eq!(snap_ok.level, HealthLevel::Healthy);
        assert!(!snap_ok.pcr7_mismatch);
        assert!(snap_ok.subheadline.contains("PCR 7 Bound (2 boots)"));
    }
}
