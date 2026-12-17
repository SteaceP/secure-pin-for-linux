#ifndef TPM_PIN_H
#define TPM_PIN_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#if defined(__has_include) && __has_include(<tss2/tss2_common.h>)
#include <tss2/tss2_common.h>
#else
#include <tss2/tss2_types.h>
#endif
#include <tss2/tss2_tpm2_types.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_rc.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TPM_PIN_DEFAULT_CONFIG_PATH "/etc/tpm-pin/config.conf"
#define TPM_PIN_DEFAULT_DATA_DIR    "/var/lib/tpm-pin"
#define TPM_PIN_MAGIC               0x54504D50  /* "TPMP" */
#define TPM_PIN_VERSION             2
#ifndef TPM_PIN_APP_VERSION
#define TPM_PIN_APP_VERSION         "1.0.14"
#endif

#define TPM_PIN_SALT_LEN            32
#define TPM_PIN_IV_LEN              12
#define TPM_PIN_TAG_LEN             16
#define TPM_PIN_KEY_LEN             32
#define TPM_PIN_MAX_PIN_LEN         64
#define TPM_PIN_MAX_PASSWORD_LEN    256
#define TPM_PIN_VERIFY_TOKEN_MAGIC  "TPM_PIN_V1_OK"
#define TPM_PIN_PCR7_DIGEST_LEN     32
#define TPM_PIN_MAX_PCR7_DIGESTS    8

#define FLAG_PCR7_BOUND             (1 << 0)
#define FLAG_KEYRING_PWD_STORED     (1 << 1)
#define FLAG_KEYRING_PWD_STALE      (1 << 2)
#define FLAG_PCR7_MULTI             (1 << 3)
#define META_PERSISTENT_FLAGS_MASK  (FLAG_PCR7_BOUND | FLAG_KEYRING_PWD_STORED | FLAG_KEYRING_PWD_STALE | FLAG_PCR7_MULTI)
#define META_FAIL_COUNT_SHIFT       16
#define META_FAIL_COUNT_MASK        0xFFFF0000U

typedef struct {
    bool     digits_only;
    uint32_t min_length;
    uint32_t max_length;
    bool     disallow_simple_pins;
    bool     enable_login;
    bool     enable_lockscreen;
    bool     enable_sudo;
    bool     enable_polkit;
    bool     enable_keyring_unlock;
    bool     bind_pcr7;
    uint8_t  pcr7_digests[TPM_PIN_MAX_PCR7_DIGESTS][TPM_PIN_PCR7_DIGEST_LEN];
    uint32_t pcr7_digest_count;
    uint32_t da_max_tries;
    uint32_t da_recovery_time;
    uint32_t da_lockout_recovery;
    char     tcti_name[128];
    char     data_dir[256];
} tpm_pin_config_t;

typedef struct {
    bool     tpm_present;
    bool     tpm_accessible;
    char     manufacturer[64];
    char     hardware_type[128];
    char     bus_encryption[64];
    bool     is_enrolled;
    bool     is_locked_out;
    uint32_t failed_tries;
    uint32_t max_tries;
    bool     pcr7_bound;
    bool     keyring_pwd_saved;
    bool     keyring_pwd_stale;
    bool     owner_auth_set;
    bool     lockout_auth_set;
    int      secure_boot_state; /* -1 = unknown/non-UEFI, 0 = disabled, 1 = enabled */
    bool     pcr7_checked;
    bool     pcr7_populated;
    bool     pcr7_match_checked;
    bool     pcr7_matches;
    uint32_t pcr7_sealed_count;
    char     pcr7_current_hex[65];
} tpm_pin_status_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t version;
    uint32_t flags;
    uint8_t  salt[TPM_PIN_SALT_LEN];
    uint16_t tpm_priv_size;
    uint16_t tpm_pub_size;
    uint16_t enc_payload_size;
    uint8_t  iv[TPM_PIN_IV_LEN];
    uint8_t  tag[TPM_PIN_TAG_LEN];
} tpm_sealed_header_t;

typedef struct {
    bool     dir_ok;
    bool     blob_exists;
    bool     blob_perms_ok;
    bool     blob_format_ok;
    bool     meta_exists;
    bool     meta_perms_ok;
    bool     meta_format_ok;
    bool     tpm_load_checked;
    bool     tpm_load_ok;
    bool     srk_persistent;
    uint32_t tpm_load_rc;
    bool     pcr7_policy_checked;
    bool     pcr7_policy_matches;
    uint32_t pcr7_sealed_count;
    char     detail[256];
} tpm_pin_blob_audit_t;

typedef struct {
    bool active;
    bool found_in_auth;
    bool before_pam_unix;
    bool has_open_err_ignore;
    bool jump_offset_ok;
    bool has_password_hook;
    bool keyring_hook_checked;
    bool keyring_hook_ok;
    char auth_file[256];
    char detail[256];
} pam_audit_result_t;

typedef enum {
    DISTRO_UNKNOWN = 0,
    DISTRO_DEBIAN_UBUNTU,
    DISTRO_FEDORA_RHEL,
    DISTRO_ARCH,
    DISTRO_OPENSUSE,
    DISTRO_GENERIC
} linux_distro_t;

/* Policy Functions */
bool tpm_pin_validate_pin(const char *pin, const tpm_pin_config_t *cfg, char *err_buf, size_t err_size);
bool tpm_pin_is_likely_pin(const char *input, const tpm_pin_config_t *cfg);
bool tpm_pin_is_service_enabled(const char *service, bool unprivileged_caller, const tpm_pin_config_t *cfg);
bool tpm_pin_service_uses_keyring(const char *service);

/* Crypto Functions */
void tpm_pin_zero(void *ptr, size_t size);
bool tpm_pin_derive_auth(const char *pin, const uint8_t *salt, size_t salt_len, uint8_t *out_auth, size_t auth_len);
bool tpm_pin_random_bytes(uint8_t *buf, size_t len);
bool tpm_pin_encrypt(const uint8_t *key, const uint8_t *iv,
                     const uint8_t *plaintext, size_t pt_len,
                     uint8_t *ciphertext, uint8_t *tag);
bool tpm_pin_decrypt(const uint8_t *key, const uint8_t *iv,
                     const uint8_t *ciphertext, size_t ct_len,
                     const uint8_t *tag, uint8_t *plaintext);
bool tpm_pin_encrypt_aad(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plaintext, size_t pt_len,
                         uint8_t *ciphertext, uint8_t *tag);
bool tpm_pin_decrypt_aad(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ciphertext, size_t ct_len,
                         const uint8_t *tag, uint8_t *plaintext);
bool tpm_pin_sha256(const uint8_t *data, size_t len, uint8_t out[TPM_PIN_PCR7_DIGEST_LEN]);
bool tpm_pin_parse_hex32(const char *hex, uint8_t out[TPM_PIN_PCR7_DIGEST_LEN]);
void tpm_pin_format_hex32(const uint8_t in[TPM_PIN_PCR7_DIGEST_LEN], char out[65]);

/* Config Functions */
void tpm_pin_config_defaults(tpm_pin_config_t *cfg);
bool tpm_pin_config_load(const char *path, tpm_pin_config_t *cfg);
bool tpm_pin_config_save(const char *path, const tpm_pin_config_t *cfg);
bool tpm_pin_config_parse_pcr7_digests(const char *val,
                                       uint8_t out_digests[][TPM_PIN_PCR7_DIGEST_LEN],
                                       uint32_t *out_count);
void tpm_pin_config_format_pcr7_digests(const tpm_pin_config_t *cfg, char *out, size_t out_sz);

/* TPM 2.0 Engine Functions */
TSS2_RC tpm_engine_init(const char *tcti_conf, ESYS_CONTEXT **esys_ctx);
void    tpm_engine_destroy(ESYS_CONTEXT **esys_ctx);
TSS2_RC tpm_engine_set_hierarchy_auth(ESYS_CONTEXT *ctx, const char *owner_auth, const char *lockout_auth);
TSS2_RC tpm_engine_get_status(ESYS_CONTEXT *ctx, tpm_pin_status_t *status);
bool    tpm_engine_sysfs_present(void);
void    tpm_engine_detect_sysfs_hardware(const char *mfg, const char *vendor_str, tpm_pin_status_t *status);
int     tpm_engine_detect_secure_boot(void);
int     tpm_engine_detect_secure_boot_from_file(const char *efivar_path);
bool    tpm_engine_is_pcr7_populated(ESYS_CONTEXT *ctx, bool *out_populated);
bool    tpm_engine_is_pcr7_populated_from_file(const char *sysfs_path, bool *out_populated,
                                               char *hex_prefix_out, size_t prefix_sz);
bool    tpm_engine_is_pcr7_populated_sysfs(bool *out_populated, char *hex_prefix_out, size_t prefix_sz);
bool    tpm_engine_read_pcr7(ESYS_CONTEXT *ctx, uint8_t out_digest[TPM_PIN_PCR7_DIGEST_LEN]);
bool    tpm_engine_read_pcr7_from_file(const char *sysfs_path, uint8_t out_digest[TPM_PIN_PCR7_DIGEST_LEN]);
bool    tpm_engine_read_pcr7_sysfs(uint8_t out_digest[TPM_PIN_PCR7_DIGEST_LEN]);
bool    tpm_engine_compute_pcr7_branch_digest(const uint8_t pcr7[TPM_PIN_PCR7_DIGEST_LEN],
                                              uint8_t out_branch[TPM_PIN_PCR7_DIGEST_LEN]);
bool    tpm_engine_compute_pcr7_auth_policy(const uint8_t (*pcr7_digests)[TPM_PIN_PCR7_DIGEST_LEN],
                                            size_t count,
                                            uint8_t out_policy[TPM_PIN_PCR7_DIGEST_LEN]);
TSS2_RC tpm_engine_probe_persistent_srk(ESYS_CONTEXT *ctx, bool *out_present, bool *out_valid);
TSS2_RC tpm_engine_probe_load_blob(ESYS_CONTEXT *ctx,
                                   const TPM2B_PRIVATE *in_priv, const TPM2B_PUBLIC *in_pub,
                                   bool *out_srk_persistent);
TSS2_RC tpm_engine_seal_key(ESYS_CONTEXT *ctx,
                           const uint8_t *auth, size_t auth_len,
                           bool bind_pcr7,
                           const uint8_t *master_key, size_t key_len,
                           TPM2B_PRIVATE *out_priv, TPM2B_PUBLIC *out_pub);
TSS2_RC tpm_engine_seal_key_pcr7_list(ESYS_CONTEXT *ctx,
                                     const uint8_t *auth, size_t auth_len,
                                     const uint8_t (*pcr7_digests)[TPM_PIN_PCR7_DIGEST_LEN],
                                     size_t pcr7_count,
                                     const uint8_t *master_key, size_t key_len,
                                     TPM2B_PRIVATE *out_priv, TPM2B_PUBLIC *out_pub);
TSS2_RC tpm_engine_unseal_key(ESYS_CONTEXT *ctx,
                             const uint8_t *auth, size_t auth_len,
                             bool bind_pcr7,
                             const TPM2B_PRIVATE *in_priv, const TPM2B_PUBLIC *in_pub,
                             uint8_t *out_key, size_t *out_key_len);
TSS2_RC tpm_engine_unseal_key_pcr7_list(ESYS_CONTEXT *ctx,
                                       const uint8_t *auth, size_t auth_len,
                                       bool bind_pcr7,
                                       const uint8_t (*pcr7_digests)[TPM_PIN_PCR7_DIGEST_LEN],
                                       size_t pcr7_count,
                                       const TPM2B_PRIVATE *in_priv, const TPM2B_PUBLIC *in_pub,
                                       uint8_t *out_key, size_t *out_key_len);
TSS2_RC tpm_engine_configure_da(ESYS_CONTEXT *ctx,
                               uint32_t max_tries, uint32_t recovery_time, uint32_t lockout_recovery);
TSS2_RC tpm_engine_reset_da_lockout(ESYS_CONTEXT *ctx);

/* High-level User Actions */
bool tpm_pin_enroll_user(uid_t uid, const char *pin, const char *password, const tpm_pin_config_t *cfg);
bool tpm_pin_change_pin(uid_t uid, const char *old_pin, const char *new_pin,
                        const char *override_password, const tpm_pin_config_t *cfg,
                        int *tpm_status_code);
bool tpm_pin_sync_keyring_password(uid_t uid, const char *pin, const char *new_password,
                                   const tpm_pin_config_t *cfg, int *tpm_status_code);
bool tpm_pin_verify_user(uid_t uid, const char *pin, const tpm_pin_config_t *cfg,
                         char *unsealed_password, size_t pwd_buf_size,
                         int *tpm_status_code);
bool tpm_pin_remove_user(uid_t uid, const tpm_pin_config_t *cfg);
bool tpm_pin_user_is_enrolled(uid_t uid, const tpm_pin_config_t *cfg);
bool tpm_pin_get_user_enrollment_flags(uid_t uid, const tpm_pin_config_t *cfg,
                                       bool *pcr7_bound, bool *keyring_pwd_saved);
size_t tpm_pin_get_user_pcr7_digests(uid_t uid, const tpm_pin_config_t *cfg,
                                     uint8_t out_digests[][TPM_PIN_PCR7_DIGEST_LEN],
                                     size_t max_digests);
bool tpm_pin_mark_keyring_stale(uid_t uid, const tpm_pin_config_t *cfg);
bool tpm_pin_is_keyring_stale(uid_t uid, const tpm_pin_config_t *cfg);
size_t tpm_pin_list_enrolled_users(const tpm_pin_config_t *cfg, uid_t *uids_out, size_t max_uids);
uint32_t tpm_pin_get_user_failed_tries(uid_t uid, const tpm_pin_config_t *cfg);
bool     tpm_pin_reset_user_failed_tries(uid_t uid, const tpm_pin_config_t *cfg);
bool tpm_pin_get_user_status(uid_t uid, const tpm_pin_config_t *cfg, tpm_pin_status_t *status);
bool tpm_pin_audit_user_blob(uid_t uid, const tpm_pin_config_t *cfg, tpm_pin_blob_audit_t *out);

/* Local System Password Verification (used by CLI enrollment, not PAM module) */
int  tpm_pin_verify_shadow_hash(const char *password, const char *shadow_hash);
int  tpm_pin_verify_system_password(const char *username, const char *password);

/* TPM Return Code Helpers */
static inline bool tpm_pin_rc_is_lockout(uint32_t rc) {
    return (rc & 0xFFFU) == (TPM2_RC_LOCKOUT & 0xFFFU);
}

static inline bool tpm_pin_rc_is_policy_fail(uint32_t rc) {
    return (((rc & 0x80U) != 0U) && ((rc & 0xBFU) == (TPM2_RC_POLICY_FAIL & 0xBFU))) ||
           ((rc & 0xFFFU) == 0x127U);
}

static inline bool tpm_pin_rc_is_transient(uint32_t rc) {
    uint32_t code = rc & 0xFFFU;
    return code == 0x922U || code == 0x90AU || code == 0x908U;
}

static inline bool tpm_pin_rc_is_bad_auth(uint32_t rc) {
    return ((rc & 0x80U) != 0U) && ((rc & 0xBFU) == 0xA2U);
}

/* Distro PAM Configuration Manager */
linux_distro_t pam_manager_detect_distro(void);
linux_distro_t pam_manager_detect_distro_from_file(const char *os_release_path);
const char    *pam_manager_distro_name(linux_distro_t distro);
bool           pam_manager_enable(const tpm_pin_config_t *cfg, char *err_buf, size_t err_len);
bool           pam_manager_disable(char *err_buf, size_t err_len);
bool           pam_manager_disable_ex(bool uninstall_mode, char *err_buf, size_t err_len);
bool           pam_manager_is_enabled(void);
bool           pam_manager_apply_auth_file(const char *filepath);
bool           pam_manager_apply_fedora_file(const char *filepath);
bool           pam_manager_remove_from_file(const char *filepath);
bool           pam_manager_configure_arch_keyring_file(const char *filepath, bool enable);
bool           pam_manager_configure_password_hook(const char *filepath, bool enable);
bool           pam_manager_audit_file(const char *filepath, bool check_password_hook, pam_audit_result_t *out);
bool           pam_manager_audit(const tpm_pin_config_t *cfg, pam_audit_result_t *out);

#ifdef __cplusplus
}
#endif

#endif /* TPM_PIN_H */
