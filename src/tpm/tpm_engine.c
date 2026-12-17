#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "tpm_pin.h"
#include <tss2/tss2_tcti.h>
#if defined(__has_include)
#  if __has_include(<tss2/tss2_tcti_device.h>)
#    include <tss2/tss2_tcti_device.h>
#  endif
#  if defined(HAVE_TCTI_SWTPM) && __has_include(<tss2/tss2_tcti_swtpm.h>)
#    include <tss2/tss2_tcti_swtpm.h>
#  endif
#  if defined(HAVE_TCTI_MSSIM) && __has_include(<tss2/tss2_tcti_mssim.h>)
#    include <tss2/tss2_tcti_mssim.h>
#  endif
#endif

static TSS2_RC init_tcti(const char *tcti_conf, TSS2_TCTI_CONTEXT **out_tcti) {
    if (!out_tcti) return TSS2_TCTI_RC_LAYER;
    *out_tcti = NULL;

    const char *conf = tcti_conf;
    if (!conf || strlen(conf) == 0) {
        /* Only check TCTI environment variable for unprivileged callers/tests */
        if (getuid() == geteuid() && geteuid() != 0) {
            conf = secure_getenv("TCTI");
        }
    }

    if (conf && conf[0] != '\0') {
        if (strncmp(conf, "mssim:", 6) == 0 || strcmp(conf, "mssim") == 0) {
#ifdef HAVE_TCTI_MSSIM
            const char *raw_args = (strncmp(conf, "mssim:", 6) == 0) ? conf + 6 : NULL;
            const char *mssim_args = (raw_args && strlen(raw_args) > 0) ? raw_args : NULL;
            size_t size = 0;
            TSS2_RC rc = Tss2_Tcti_Mssim_Init(NULL, &size, mssim_args);
            if (rc != TSS2_RC_SUCCESS) return rc;

            TSS2_TCTI_CONTEXT *ctx = (TSS2_TCTI_CONTEXT *)malloc(size);
            if (!ctx) return TSS2_TCTI_RC_LAYER;

            rc = Tss2_Tcti_Mssim_Init(ctx, &size, mssim_args);
            if (rc != TSS2_RC_SUCCESS) {
                free(ctx);
                return rc;
            }
            *out_tcti = ctx;
            return TSS2_RC_SUCCESS;
#else
            return TSS2_TCTI_RC_LAYER;
#endif
        } else if (strncmp(conf, "swtpm:", 6) == 0 || strcmp(conf, "swtpm") == 0) {
#ifdef HAVE_TCTI_SWTPM
            const char *raw_args = (strncmp(conf, "swtpm:", 6) == 0) ? conf + 6 : NULL;
            char swtpm_buf[256];
            const char *swtpm_args = NULL;

            if (raw_args && strlen(raw_args) > 0) {
                if (strstr(raw_args, "host=") == NULL && strstr(raw_args, "path=") == NULL) {
                    snprintf(swtpm_buf, sizeof(swtpm_buf), "host=127.0.0.1,%s", raw_args);
                    swtpm_args = swtpm_buf;
                } else {
                    swtpm_args = raw_args;
                }
            }
            size_t size = 0;
            TSS2_RC rc = Tss2_Tcti_Swtpm_Init(NULL, &size, swtpm_args);
            if (rc != TSS2_RC_SUCCESS) return rc;

            TSS2_TCTI_CONTEXT *ctx = (TSS2_TCTI_CONTEXT *)malloc(size);
            if (!ctx) return TSS2_TCTI_RC_LAYER;

            rc = Tss2_Tcti_Swtpm_Init(ctx, &size, swtpm_args);
            if (rc != TSS2_RC_SUCCESS) {
                free(ctx);
                return rc;
            }
            *out_tcti = ctx;
            return TSS2_RC_SUCCESS;
#else
            return TSS2_TCTI_RC_LAYER;
#endif
        } else if (strncmp(conf, "device:", 7) == 0 || strcmp(conf, "device") == 0) {
            const char *dev_path = (strncmp(conf, "device:", 7) == 0) ? conf + 7 : "/dev/tpmrm0";
            if (strlen(dev_path) == 0) dev_path = "/dev/tpmrm0";
            size_t size = 0;
            TSS2_RC rc = Tss2_Tcti_Device_Init(NULL, &size, dev_path);
            if (rc != TSS2_RC_SUCCESS) return rc;

            TSS2_TCTI_CONTEXT *ctx = (TSS2_TCTI_CONTEXT *)malloc(size);
            if (!ctx) return TSS2_TCTI_RC_LAYER;

            rc = Tss2_Tcti_Device_Init(ctx, &size, dev_path);
            if (rc != TSS2_RC_SUCCESS) {
                free(ctx);
                return rc;
            }
            *out_tcti = ctx;
            return TSS2_RC_SUCCESS;
        }
        return TSS2_TCTI_RC_LAYER;
    }

    if (faccessat(AT_FDCWD, "/dev/tpmrm0", R_OK | W_OK, AT_EACCESS) == 0) {
        size_t size = 0;
        TSS2_RC rc = Tss2_Tcti_Device_Init(NULL, &size, "/dev/tpmrm0");
        if (rc == TSS2_RC_SUCCESS) {
            TSS2_TCTI_CONTEXT *ctx = (TSS2_TCTI_CONTEXT *)malloc(size);
            if (ctx) {
                rc = Tss2_Tcti_Device_Init(ctx, &size, "/dev/tpmrm0");
                if (rc == TSS2_RC_SUCCESS) {
                    *out_tcti = ctx;
                    return TSS2_RC_SUCCESS;
                }
                free(ctx);
            }
        }
    } else if (faccessat(AT_FDCWD, "/dev/tpm0", R_OK | W_OK, AT_EACCESS) == 0) {
        size_t size = 0;
        TSS2_RC rc = Tss2_Tcti_Device_Init(NULL, &size, "/dev/tpm0");
        if (rc == TSS2_RC_SUCCESS) {
            TSS2_TCTI_CONTEXT *ctx = (TSS2_TCTI_CONTEXT *)malloc(size);
            if (ctx) {
                rc = Tss2_Tcti_Device_Init(ctx, &size, "/dev/tpm0");
                if (rc == TSS2_RC_SUCCESS) {
                    *out_tcti = ctx;
                    return TSS2_RC_SUCCESS;
                }
                free(ctx);
            }
        }
    }

    /* Do not pass NULL TCTI to Esys_Initialize, preventing tctildr from probing localhost TCP sockets */
    return TSS2_TCTI_RC_LAYER;
}

TSS2_RC tpm_engine_init(const char *tcti_conf, ESYS_CONTEXT **esys_ctx) {
    if (!esys_ctx) return TSS2_ESYS_RC_BAD_REFERENCE;
    *esys_ctx = NULL;

    TSS2_TCTI_CONTEXT *tcti = NULL;
    TSS2_RC rc = init_tcti(tcti_conf, &tcti);
    if (rc != TSS2_RC_SUCCESS || !tcti) {
        if (tcti) {
            Tss2_Tcti_Finalize(tcti);
            free(tcti);
        }
        return (rc != TSS2_RC_SUCCESS) ? rc : TSS2_TCTI_RC_LAYER;
    }

    rc = Esys_Initialize(esys_ctx, tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        if (tcti) {
            Tss2_Tcti_Finalize(tcti);
            free(tcti);
        }
        return rc;
    }

    const char *env_owner = secure_getenv("TPM_PIN_OWNER_AUTH");
    const char *env_lockout = secure_getenv("TPM_PIN_LOCKOUT_AUTH");
    (void)tpm_engine_set_hierarchy_auth(*esys_ctx, env_owner, env_lockout);

    return TSS2_RC_SUCCESS;
}

TSS2_RC tpm_engine_set_hierarchy_auth(ESYS_CONTEXT *ctx, const char *owner_auth, const char *lockout_auth) {
    if (!ctx) return TSS2_ESYS_RC_BAD_REFERENCE;

    if (owner_auth && owner_auth[0] != '\0') {
        size_t len = strlen(owner_auth);
        TPM2B_AUTH auth;
        memset(&auth, 0, sizeof(auth));
        if (len > sizeof(auth.buffer)) {
            return TSS2_ESYS_RC_BAD_REFERENCE;
        }
        auth.size = (UINT16)len;
        memcpy(auth.buffer, owner_auth, len);
        TSS2_RC rc = Esys_TR_SetAuth(ctx, ESYS_TR_RH_OWNER, &auth);
        tpm_pin_zero(&auth, sizeof(auth));
        if (rc != TSS2_RC_SUCCESS) {
            return rc;
        }
    }

    if (lockout_auth && lockout_auth[0] != '\0') {
        size_t len = strlen(lockout_auth);
        TPM2B_AUTH auth;
        memset(&auth, 0, sizeof(auth));
        if (len > sizeof(auth.buffer)) {
            return TSS2_ESYS_RC_BAD_REFERENCE;
        }
        auth.size = (UINT16)len;
        memcpy(auth.buffer, lockout_auth, len);
        TSS2_RC rc = Esys_TR_SetAuth(ctx, ESYS_TR_RH_LOCKOUT, &auth);
        tpm_pin_zero(&auth, sizeof(auth));
        if (rc != TSS2_RC_SUCCESS) {
            return rc;
        }
    }

    return TSS2_RC_SUCCESS;
}

void tpm_engine_destroy(ESYS_CONTEXT **esys_ctx) {
    if (esys_ctx && *esys_ctx) {
        TSS2_TCTI_CONTEXT *tcti = NULL;
        Esys_GetTcti(*esys_ctx, &tcti);
        Esys_Finalize(esys_ctx);
        *esys_ctx = NULL;
        if (tcti) {
            Tss2_Tcti_Finalize(tcti);
            free(tcti);
        }
    }
}

#define TPM_TRANSIENT_MAX_RETRIES 5

static void tpm_retry_backoff_ms(unsigned int ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000L);
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {}
}

static void fill_pcr7_selection(TPML_PCR_SELECTION *pcrSel) {
    memset(pcrSel, 0, sizeof(*pcrSel));
    pcrSel->count = 1;
    pcrSel->pcrSelections[0].hash = TPM2_ALG_SHA256;
    pcrSel->pcrSelections[0].sizeofSelect = 3;
    pcrSel->pcrSelections[0].pcrSelect[0] = (1 << 7); /* PCR 7 */
}

static TSS2_RC create_primary_storage_key(ESYS_CONTEXT *ctx, ESYS_TR *primaryHandle) {
    TPM2B_SENSITIVE_CREATE inSensitivePrimary;
    memset(&inSensitivePrimary, 0, sizeof(inSensitivePrimary));

    TPM2B_PUBLIC inPublic;
    memset(&inPublic, 0, sizeof(inPublic));

    /* Try ECC NIST P256 Storage Primary first */
    inPublic.publicArea.type = TPM2_ALG_ECC;
    inPublic.publicArea.nameAlg = TPM2_ALG_SHA256;
    inPublic.publicArea.objectAttributes =
        TPMA_OBJECT_RESTRICTED |
        TPMA_OBJECT_DECRYPT |
        TPMA_OBJECT_FIXEDTPM |
        TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN |
        TPMA_OBJECT_USERWITHAUTH;
    inPublic.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
    inPublic.publicArea.parameters.eccDetail.symmetric.keyBits.aes = 128;
    inPublic.publicArea.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    inPublic.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    inPublic.publicArea.parameters.eccDetail.curveID = 0x0003; /* NIST P-256 */
    inPublic.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;

    TPM2B_DATA outsideInfo;
    memset(&outsideInfo, 0, sizeof(outsideInfo));
    TPML_PCR_SELECTION creationPCR;
    memset(&creationPCR, 0, sizeof(creationPCR));

    TSS2_RC rc = TSS2_RC_SUCCESS;
    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        rc = Esys_CreatePrimary(
            ctx,
            ESYS_TR_RH_OWNER,
            ESYS_TR_PASSWORD,
            ESYS_TR_NONE,
            ESYS_TR_NONE,
            &inSensitivePrimary,
            &inPublic,
            &outsideInfo,
            &creationPCR,
            primaryHandle,
            NULL, NULL, NULL, NULL
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }

    if (rc == TSS2_RC_SUCCESS) return rc;

    /* Fallback to RSA 2048 Storage Primary */
    memset(&inPublic, 0, sizeof(inPublic));
    inPublic.publicArea.type = TPM2_ALG_RSA;
    inPublic.publicArea.nameAlg = TPM2_ALG_SHA256;
    inPublic.publicArea.objectAttributes =
        TPMA_OBJECT_RESTRICTED |
        TPMA_OBJECT_DECRYPT |
        TPMA_OBJECT_FIXEDTPM |
        TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN |
        TPMA_OBJECT_USERWITHAUTH;
    inPublic.publicArea.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_AES;
    inPublic.publicArea.parameters.rsaDetail.symmetric.keyBits.aes = 128;
    inPublic.publicArea.parameters.rsaDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    inPublic.publicArea.parameters.rsaDetail.scheme.scheme = TPM2_ALG_NULL;
    inPublic.publicArea.parameters.rsaDetail.keyBits = 2048;

    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        rc = Esys_CreatePrimary(
            ctx,
            ESYS_TR_RH_OWNER,
            ESYS_TR_PASSWORD,
            ESYS_TR_NONE,
            ESYS_TR_NONE,
            &inSensitivePrimary,
            &inPublic,
            &outsideInfo,
            &creationPCR,
            primaryHandle,
            NULL, NULL, NULL, NULL
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }
    return rc;
}

#define TPM_PIN_PERSISTENT_SRK_HANDLE ((TPM2_HANDLE)0x81005450U)

static TSS2_RC acquire_primary_storage_key(ESYS_CONTEXT *ctx, ESYS_TR *primaryHandle, bool *out_is_persistent) {
    if (!ctx || !primaryHandle || !out_is_persistent) return TSS2_ESYS_RC_BAD_REFERENCE;
    *primaryHandle = ESYS_TR_NONE;
    *out_is_persistent = false;

    const TPMA_OBJECT req_attrs =
        TPMA_OBJECT_RESTRICTED |
        TPMA_OBJECT_DECRYPT |
        TPMA_OBJECT_FIXEDTPM |
        TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN |
        TPMA_OBJECT_USERWITHAUTH;

    ESYS_TR pers = ESYS_TR_NONE;
    TSS2_RC rc = Esys_TR_FromTPMPublic(
        ctx,
        TPM_PIN_PERSISTENT_SRK_HANDLE,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        &pers
    );
    if (rc == TSS2_RC_SUCCESS && pers != ESYS_TR_NONE) {
        TPM2B_PUBLIC *pub = NULL;
        rc = Esys_ReadPublic(ctx, pers, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub, NULL, NULL);
        bool sym_ok = false;
        if (rc == TSS2_RC_SUCCESS && pub != NULL) {
            if (pub->publicArea.type == TPM2_ALG_ECC) {
                const TPMT_SYM_DEF_OBJECT *sym = &pub->publicArea.parameters.eccDetail.symmetric;
                sym_ok = (sym->algorithm == TPM2_ALG_AES &&
                          sym->keyBits.aes == 128 &&
                          sym->mode.aes == TPM2_ALG_CFB);
            } else if (pub->publicArea.type == TPM2_ALG_RSA) {
                const TPMT_SYM_DEF_OBJECT *sym = &pub->publicArea.parameters.rsaDetail.symmetric;
                sym_ok = (sym->algorithm == TPM2_ALG_AES &&
                          sym->keyBits.aes == 128 &&
                          sym->mode.aes == TPM2_ALG_CFB);
            }
        }
        bool valid = (rc == TSS2_RC_SUCCESS && pub != NULL &&
                      sym_ok &&
                      pub->publicArea.nameAlg == TPM2_ALG_SHA256 &&
                      (pub->publicArea.objectAttributes & req_attrs) == req_attrs);
        if (pub) {
            Esys_Free(pub);
        }
        if (valid) {
            *primaryHandle = pers;
            *out_is_persistent = true;
            return TSS2_RC_SUCCESS;
        }
        Esys_TR_Close(ctx, &pers);
    }

    rc = create_primary_storage_key(ctx, primaryHandle);
    if (rc != TSS2_RC_SUCCESS) {
        return rc;
    }

    ESYS_TR newPers = ESYS_TR_NONE;
    TSS2_RC ev_rc = Esys_EvictControl(
        ctx,
        ESYS_TR_RH_OWNER,
        *primaryHandle,
        ESYS_TR_PASSWORD,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        TPM_PIN_PERSISTENT_SRK_HANDLE,
        &newPers
    );
    if (ev_rc == TSS2_RC_SUCCESS && newPers != ESYS_TR_NONE) {
        Esys_FlushContext(ctx, *primaryHandle);
        *primaryHandle = newPers;
        *out_is_persistent = true;
    } else {
        *out_is_persistent = false;
    }
    return TSS2_RC_SUCCESS;
}

static void release_primary_storage_key(ESYS_CONTEXT *ctx, ESYS_TR *primaryHandle, bool is_persistent) {
    if (!ctx || !primaryHandle || *primaryHandle == ESYS_TR_NONE) return;
    if (is_persistent) {
        Esys_TR_Close(ctx, primaryHandle);
    } else {
        Esys_FlushContext(ctx, *primaryHandle);
    }
    *primaryHandle = ESYS_TR_NONE;
}

bool tpm_engine_compute_pcr7_branch_digest(const uint8_t pcr7[TPM_PIN_PCR7_DIGEST_LEN],
                                           uint8_t out_branch[TPM_PIN_PCR7_DIGEST_LEN]) {
    if (!pcr7 || !out_branch) return false;

    uint8_t pcr_hash[TPM_PIN_PCR7_DIGEST_LEN];
    if (!tpm_pin_sha256(pcr7, TPM_PIN_PCR7_DIGEST_LEN, pcr_hash)) {
        return false;
    }

    /* TPM2_PolicyPCR extends policyDigest = SHA256(0^32 || CC_PolicyPCR || TPML_PCR_SELECTION || pcr_hash) */
    uint8_t buf[32 + 4 + 10 + 32];
    memset(buf, 0, sizeof(buf));
    /* TPM2_CC_PolicyPCR = 0x0000017F */
    buf[32] = 0x00;
    buf[33] = 0x00;
    buf[34] = 0x01;
    buf[35] = 0x7F;
    /* Marshaled TPML_PCR_SELECTION for count=1, SHA256 (0x000B), sizeofSelect=3, PCR 7 (0x80, 0x00, 0x00) */
    static const uint8_t sel_bytes[10] = {
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x0B,
        0x03,
        0x80, 0x00, 0x00
    };
    memcpy(buf + 36, sel_bytes, sizeof(sel_bytes));
    memcpy(buf + 46, pcr_hash, TPM_PIN_PCR7_DIGEST_LEN);

    bool ok = tpm_pin_sha256(buf, sizeof(buf), out_branch);
    tpm_pin_zero(pcr_hash, sizeof(pcr_hash));
    tpm_pin_zero(buf, sizeof(buf));
    return ok;
}

bool tpm_engine_compute_pcr7_auth_policy(const uint8_t (*pcr7_digests)[TPM_PIN_PCR7_DIGEST_LEN],
                                         size_t count,
                                         uint8_t out_policy[TPM_PIN_PCR7_DIGEST_LEN]) {
    if (!pcr7_digests || !out_policy || count == 0 || count > TPM_PIN_MAX_PCR7_DIGESTS) {
        return false;
    }

    uint8_t branches[TPM_PIN_MAX_PCR7_DIGESTS][TPM_PIN_PCR7_DIGEST_LEN];
    for (size_t i = 0; i < count; i++) {
        if (!tpm_engine_compute_pcr7_branch_digest(pcr7_digests[i], branches[i])) {
            return false;
        }
    }

    uint8_t prev[TPM_PIN_PCR7_DIGEST_LEN];
    if (count == 1) {
        memcpy(prev, branches[0], TPM_PIN_PCR7_DIGEST_LEN);
    } else {
        /* TPM2_PolicyOR sets policyDigest = SHA256(0^32 || CC_PolicyOR || digest[0] || ... || digest[count-1]) */
        uint8_t or_buf[32 + 4 + TPM_PIN_MAX_PCR7_DIGESTS * TPM_PIN_PCR7_DIGEST_LEN];
        memset(or_buf, 0, sizeof(or_buf));
        /* TPM2_CC_PolicyOR = 0x00000171 */
        or_buf[32] = 0x00;
        or_buf[33] = 0x00;
        or_buf[34] = 0x01;
        or_buf[35] = 0x71;
        for (size_t i = 0; i < count; i++) {
            memcpy(or_buf + 36 + i * TPM_PIN_PCR7_DIGEST_LEN, branches[i], TPM_PIN_PCR7_DIGEST_LEN);
        }
        size_t or_len = 36 + count * TPM_PIN_PCR7_DIGEST_LEN;
        if (!tpm_pin_sha256(or_buf, or_len, prev)) {
            return false;
        }
    }

    /* TPM2_PolicyAuthValue sets policyDigest = SHA256(prev || CC_PolicyAuthValue) */
    uint8_t auth_buf[32 + 4];
    memcpy(auth_buf, prev, 32);
    /* TPM2_CC_PolicyAuthValue = 0x0000016B */
    auth_buf[32] = 0x00;
    auth_buf[33] = 0x00;
    auth_buf[34] = 0x01;
    auth_buf[35] = 0x6B;
    return tpm_pin_sha256(auth_buf, sizeof(auth_buf), out_policy);
}

static bool fill_pcr7_branch_list(const uint8_t (*pcr7_digests)[TPM_PIN_PCR7_DIGEST_LEN],
                                  size_t pcr7_count,
                                  TPML_DIGEST *out_list) {
    if (!pcr7_digests || !out_list || pcr7_count < 2 || pcr7_count > TPM_PIN_MAX_PCR7_DIGESTS) {
        return false;
    }
    memset(out_list, 0, sizeof(*out_list));
    out_list->count = (UINT32)pcr7_count;
    for (size_t i = 0; i < pcr7_count; i++) {
        out_list->digests[i].size = TPM_PIN_PCR7_DIGEST_LEN;
        if (!tpm_engine_compute_pcr7_branch_digest(pcr7_digests[i], out_list->digests[i].buffer)) {
            return false;
        }
    }
    return true;
}

TSS2_RC tpm_engine_seal_key_pcr7_list(ESYS_CONTEXT *ctx,
                                      const uint8_t *auth, size_t auth_len,
                                      const uint8_t (*pcr7_digests)[TPM_PIN_PCR7_DIGEST_LEN],
                                      size_t pcr7_count,
                                      const uint8_t *master_key, size_t key_len,
                                      TPM2B_PRIVATE *out_priv, TPM2B_PUBLIC *out_pub) {
    if (!ctx || !auth || !master_key || !out_priv || !out_pub) return TSS2_ESYS_RC_BAD_REFERENCE;
    if (pcr7_count > TPM_PIN_MAX_PCR7_DIGESTS) return TSS2_ESYS_RC_BAD_REFERENCE;
    if (pcr7_count >= 2 && !pcr7_digests) return TSS2_ESYS_RC_BAD_REFERENCE;

    ESYS_TR primaryHandle = ESYS_TR_NONE;
    bool is_persistent = false;
    TSS2_RC rc = acquire_primary_storage_key(ctx, &primaryHandle, &is_persistent);
    if (rc != TSS2_RC_SUCCESS) return rc;

    TPM2B_SENSITIVE_CREATE inSensitive;
    memset(&inSensitive, 0, sizeof(inSensitive));
    if (auth_len > sizeof(inSensitive.sensitive.userAuth.buffer) ||
        key_len > sizeof(inSensitive.sensitive.data.buffer)) {
        release_primary_storage_key(ctx, &primaryHandle, is_persistent);
        return TSS2_ESYS_RC_BAD_REFERENCE;
    }
    inSensitive.sensitive.userAuth.size = (UINT16)auth_len;
    memcpy(inSensitive.sensitive.userAuth.buffer, auth, auth_len);
    inSensitive.sensitive.data.size = (UINT16)key_len;
    memcpy(inSensitive.sensitive.data.buffer, master_key, key_len);

    TPM2B_PUBLIC inPublic;
    memset(&inPublic, 0, sizeof(inPublic));
    inPublic.publicArea.type = TPM2_ALG_KEYEDHASH;
    inPublic.publicArea.nameAlg = TPM2_ALG_SHA256;
    /* TPMA_OBJECT_NODA is 0: hardware Dictionary Attack lockout is enabled */
    inPublic.publicArea.objectAttributes =
        TPMA_OBJECT_FIXEDTPM |
        TPMA_OBJECT_FIXEDPARENT;
    inPublic.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL;

    if (pcr7_count > 0) {
        ESYS_TR trialSession = ESYS_TR_NONE;
        TPMT_SYM_DEF sym_null;
        memset(&sym_null, 0, sizeof(sym_null));
        sym_null.algorithm = TPM2_ALG_NULL;

        rc = Esys_StartAuthSession(
            ctx, ESYS_TR_NONE, ESYS_TR_NONE,
            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
            NULL, TPM2_SE_TRIAL, &sym_null, TPM2_ALG_SHA256,
            &trialSession
        );
        if (rc != TSS2_RC_SUCCESS) {
            tpm_pin_zero(&inSensitive, sizeof(inSensitive));
            release_primary_storage_key(ctx, &primaryHandle, is_persistent);
            return rc;
        }

        if (pcr7_count == 1) {
            TPML_PCR_SELECTION pcrSel;
            fill_pcr7_selection(&pcrSel);
            TPM2B_DIGEST pcrDigest;
            TPM2B_DIGEST *pcrDigestPtr = NULL;
            if (pcr7_digests != NULL) {
                memset(&pcrDigest, 0, sizeof(pcrDigest));
                pcrDigest.size = TPM_PIN_PCR7_DIGEST_LEN;
                if (!tpm_pin_sha256(pcr7_digests[0], TPM_PIN_PCR7_DIGEST_LEN, pcrDigest.buffer)) {
                    Esys_FlushContext(ctx, trialSession);
                    tpm_pin_zero(&inSensitive, sizeof(inSensitive));
                    release_primary_storage_key(ctx, &primaryHandle, is_persistent);
                    return TSS2_ESYS_RC_BAD_REFERENCE;
                }
                pcrDigestPtr = &pcrDigest;
            }
            rc = Esys_PolicyPCR(ctx, trialSession, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                pcrDigestPtr, &pcrSel);
        } else {
            TPML_DIGEST branchList;
            if (!fill_pcr7_branch_list(pcr7_digests, pcr7_count, &branchList)) {
                Esys_FlushContext(ctx, trialSession);
                tpm_pin_zero(&inSensitive, sizeof(inSensitive));
                release_primary_storage_key(ctx, &primaryHandle, is_persistent);
                return TSS2_ESYS_RC_BAD_REFERENCE;
            }
            rc = Esys_PolicyOR(ctx, trialSession, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &branchList);
        }
        if (rc != TSS2_RC_SUCCESS) {
            Esys_FlushContext(ctx, trialSession);
            tpm_pin_zero(&inSensitive, sizeof(inSensitive));
            release_primary_storage_key(ctx, &primaryHandle, is_persistent);
            return rc;
        }

        /* Bind user authorization (PIN auth) to policy session */
        rc = Esys_PolicyAuthValue(ctx, trialSession, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE);
        if (rc != TSS2_RC_SUCCESS) {
            Esys_FlushContext(ctx, trialSession);
            tpm_pin_zero(&inSensitive, sizeof(inSensitive));
            release_primary_storage_key(ctx, &primaryHandle, is_persistent);
            return rc;
        }

        TPM2B_DIGEST *policyDigest = NULL;
        rc = Esys_PolicyGetDigest(ctx, trialSession, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &policyDigest);
        if (rc != TSS2_RC_SUCCESS || !policyDigest) {
            Esys_FlushContext(ctx, trialSession);
            tpm_pin_zero(&inSensitive, sizeof(inSensitive));
            release_primary_storage_key(ctx, &primaryHandle, is_persistent);
            return (rc != TSS2_RC_SUCCESS) ? rc : TSS2_ESYS_RC_BAD_REFERENCE;
        }

        inPublic.publicArea.authPolicy = *policyDigest;
        inPublic.publicArea.objectAttributes |= TPMA_OBJECT_ADMINWITHPOLICY;
        Esys_Free(policyDigest);
        Esys_FlushContext(ctx, trialSession);
    } else {
        inPublic.publicArea.objectAttributes |= TPMA_OBJECT_USERWITHAUTH;
    }

    TPM2B_DATA outsideInfo;
    memset(&outsideInfo, 0, sizeof(outsideInfo));
    TPML_PCR_SELECTION creationPCR;
    memset(&creationPCR, 0, sizeof(creationPCR));

    TPM2B_PRIVATE *outPrivate = NULL;
    TPM2B_PUBLIC  *outPublic = NULL;

    ESYS_TR authSession = ESYS_TR_NONE;
    TPMT_SYM_DEF sym_aes;
    memset(&sym_aes, 0, sizeof(sym_aes));
    sym_aes.algorithm = TPM2_ALG_AES;
    sym_aes.keyBits.aes = 128;
    sym_aes.mode.aes = TPM2_ALG_CFB;

    TSS2_RC s_rc = Esys_StartAuthSession(
        ctx, primaryHandle, ESYS_TR_NONE,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, TPM2_SE_HMAC, &sym_aes, TPM2_ALG_SHA256,
        &authSession
    );
    if (s_rc != TSS2_RC_SUCCESS) {
        tpm_pin_zero(&inSensitive, sizeof(inSensitive));
        release_primary_storage_key(ctx, &primaryHandle, is_persistent);
        return s_rc;
    }
    s_rc = Esys_TRSess_SetAttributes(ctx, authSession,
        TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT | TPMA_SESSION_CONTINUESESSION,
        0xff);
    if (s_rc != TSS2_RC_SUCCESS) {
        tpm_pin_zero(&inSensitive, sizeof(inSensitive));
        Esys_FlushContext(ctx, authSession);
        release_primary_storage_key(ctx, &primaryHandle, is_persistent);
        return s_rc;
    }

    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        outPrivate = NULL;
        outPublic = NULL;
        rc = Esys_Create(
            ctx,
            primaryHandle,
            authSession,
            ESYS_TR_NONE,
            ESYS_TR_NONE,
            &inSensitive,
            &inPublic,
            &outsideInfo,
            &creationPCR,
            &outPrivate,
            &outPublic,
            NULL, NULL, NULL
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }

    tpm_pin_zero(&inSensitive, sizeof(inSensitive));

    if (authSession != ESYS_TR_PASSWORD && authSession != ESYS_TR_NONE) {
        Esys_FlushContext(ctx, authSession);
    }

    if (rc == TSS2_RC_SUCCESS) {
        *out_priv = *outPrivate;
        *out_pub  = *outPublic;
        Esys_Free(outPrivate);
        Esys_Free(outPublic);
    }

    release_primary_storage_key(ctx, &primaryHandle, is_persistent);
    return rc;
}

TSS2_RC tpm_engine_seal_key(ESYS_CONTEXT *ctx,
                           const uint8_t *auth, size_t auth_len,
                           bool bind_pcr7,
                           const uint8_t *master_key, size_t key_len,
                           TPM2B_PRIVATE *out_priv, TPM2B_PUBLIC *out_pub) {
    return tpm_engine_seal_key_pcr7_list(ctx, auth, auth_len,
                                         NULL, bind_pcr7 ? 1 : 0,
                                         master_key, key_len, out_priv, out_pub);
}

TSS2_RC tpm_engine_unseal_key_pcr7_list(ESYS_CONTEXT *ctx,
                                       const uint8_t *auth, size_t auth_len,
                                       bool bind_pcr7,
                                       const uint8_t (*pcr7_digests)[TPM_PIN_PCR7_DIGEST_LEN],
                                       size_t pcr7_count,
                                       const TPM2B_PRIVATE *in_priv, const TPM2B_PUBLIC *in_pub,
                                       uint8_t *out_key, size_t *out_key_len) {
    if (!ctx || !auth || !in_priv || !in_pub || !out_key || !out_key_len) return TSS2_ESYS_RC_BAD_REFERENCE;
    if (pcr7_count > TPM_PIN_MAX_PCR7_DIGESTS) return TSS2_ESYS_RC_BAD_REFERENCE;
    if (bind_pcr7 && pcr7_count >= 2 && !pcr7_digests) return TSS2_ESYS_RC_BAD_REFERENCE;

    ESYS_TR primaryHandle = ESYS_TR_NONE;
    bool is_persistent = false;
    TSS2_RC rc = acquire_primary_storage_key(ctx, &primaryHandle, &is_persistent);
    if (rc != TSS2_RC_SUCCESS) return rc;

    ESYS_TR itemHandle = ESYS_TR_NONE;
    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        rc = Esys_Load(
            ctx,
            primaryHandle,
            ESYS_TR_PASSWORD,
            ESYS_TR_NONE,
            ESYS_TR_NONE,
            in_priv,
            in_pub,
            &itemHandle
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }

    if (rc != TSS2_RC_SUCCESS && is_persistent) {
        release_primary_storage_key(ctx, &primaryHandle, true);
        is_persistent = false;
        TSS2_RC fb_rc = create_primary_storage_key(ctx, &primaryHandle);
        if (fb_rc == TSS2_RC_SUCCESS) {
            for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
                rc = Esys_Load(
                    ctx,
                    primaryHandle,
                    ESYS_TR_PASSWORD,
                    ESYS_TR_NONE,
                    ESYS_TR_NONE,
                    in_priv,
                    in_pub,
                    &itemHandle
                );
                if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
                    break;
                }
                tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
            }
        } else {
            rc = fb_rc;
        }
    }

    if (rc != TSS2_RC_SUCCESS) {
        release_primary_storage_key(ctx, &primaryHandle, is_persistent);
        return rc;
    }

    TPM2B_AUTH authVal;
    memset(&authVal, 0, sizeof(authVal));
    if (auth_len > sizeof(authVal.buffer)) {
        Esys_FlushContext(ctx, itemHandle);
        release_primary_storage_key(ctx, &primaryHandle, is_persistent);
        return TSS2_ESYS_RC_BAD_REFERENCE;
    }
    authVal.size = (UINT16)auth_len;
    memcpy(authVal.buffer, auth, auth_len);
    rc = Esys_TR_SetAuth(ctx, itemHandle, &authVal);
    if (rc != TSS2_RC_SUCCESS) {
        tpm_pin_zero(&authVal, sizeof(authVal));
        Esys_FlushContext(ctx, itemHandle);
        release_primary_storage_key(ctx, &primaryHandle, is_persistent);
        return rc;
    }

    TPM2B_SENSITIVE_DATA *outData = NULL;

    if (bind_pcr7) {
        ESYS_TR policySession = ESYS_TR_NONE;
        TPMT_SYM_DEF sym_aes;
        memset(&sym_aes, 0, sizeof(sym_aes));
        sym_aes.algorithm = TPM2_ALG_AES;
        sym_aes.keyBits.aes = 128;
        sym_aes.mode.aes = TPM2_ALG_CFB;

        rc = Esys_StartAuthSession(
            ctx, primaryHandle, ESYS_TR_NONE,
            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
            NULL, TPM2_SE_POLICY, &sym_aes, TPM2_ALG_SHA256,
            &policySession
        );

        if (rc == TSS2_RC_SUCCESS) {
            rc = Esys_TRSess_SetAttributes(ctx, policySession,
                TPMA_SESSION_ENCRYPT | TPMA_SESSION_CONTINUESESSION,
                0xff);

            if (rc == TSS2_RC_SUCCESS) {
                TPML_PCR_SELECTION pcrSel;
                fill_pcr7_selection(&pcrSel);
                rc = Esys_PolicyPCR(ctx, policySession, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL, &pcrSel);
                if (rc == TSS2_RC_SUCCESS && pcr7_count >= 2 && pcr7_digests != NULL) {
                    TPML_DIGEST branchList;
                    if (!fill_pcr7_branch_list(pcr7_digests, pcr7_count, &branchList)) {
                        rc = TSS2_ESYS_RC_BAD_REFERENCE;
                    } else {
                        rc = Esys_PolicyOR(ctx, policySession, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &branchList);
                        /* Normalize TPM2_RC_VALUE from PolicyOR mismatch to TPM2_RC_POLICY_FAIL */
                        if (((rc & 0x80U) != 0U) && ((rc & 0xBFU) == (TPM2_RC_VALUE & 0xBFU))) {
                            rc = TPM2_RC_POLICY_FAIL;
                        }
                    }
                }
                if (rc == TSS2_RC_SUCCESS) {
                    rc = Esys_PolicyAuthValue(ctx, policySession, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE);
                    if (rc == TSS2_RC_SUCCESS) {
                        for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
                            outData = NULL;
                            rc = Esys_Unseal(
                                ctx,
                                itemHandle,
                                policySession,
                                ESYS_TR_NONE,
                                ESYS_TR_NONE,
                                &outData
                            );
                            if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
                                break;
                            }
                            tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
                        }
                    }
                }
            }
            Esys_FlushContext(ctx, policySession);
        }
    } else {
        ESYS_TR authSession = ESYS_TR_NONE;
        TPMT_SYM_DEF sym_aes;
        memset(&sym_aes, 0, sizeof(sym_aes));
        sym_aes.algorithm = TPM2_ALG_AES;
        sym_aes.keyBits.aes = 128;
        sym_aes.mode.aes = TPM2_ALG_CFB;

        TSS2_RC s_rc = Esys_StartAuthSession(
            ctx, primaryHandle, ESYS_TR_NONE,
            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
            NULL, TPM2_SE_HMAC, &sym_aes, TPM2_ALG_SHA256,
            &authSession
        );
        if (s_rc != TSS2_RC_SUCCESS) {
            tpm_pin_zero(&authVal, sizeof(authVal));
            Esys_FlushContext(ctx, itemHandle);
            release_primary_storage_key(ctx, &primaryHandle, is_persistent);
            return s_rc;
        }
        rc = Esys_TRSess_SetAttributes(ctx, authSession,
            TPMA_SESSION_ENCRYPT | TPMA_SESSION_CONTINUESESSION,
            0xff);

        if (rc == TSS2_RC_SUCCESS) {
            for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
                outData = NULL;
                rc = Esys_Unseal(
                    ctx,
                    itemHandle,
                    authSession,
                    ESYS_TR_NONE,
                    ESYS_TR_NONE,
                    &outData
                );
                if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
                    break;
                }
                tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
            }
        }

        if (authSession != ESYS_TR_NONE) {
            Esys_FlushContext(ctx, authSession);
        }
    }

    tpm_pin_zero(&authVal, sizeof(authVal));

    if (rc == TSS2_RC_SUCCESS) {
        if (!outData || outData->size > *out_key_len) {
            if (outData) {
                tpm_pin_zero(outData->buffer, outData->size);
                Esys_Free(outData);
            }
            Esys_FlushContext(ctx, itemHandle);
            release_primary_storage_key(ctx, &primaryHandle, is_persistent);
            return TSS2_ESYS_RC_BAD_REFERENCE;
        }
        memcpy(out_key, outData->buffer, outData->size);
        *out_key_len = outData->size;
        tpm_pin_zero(outData->buffer, outData->size);
        Esys_Free(outData);
    }

    Esys_FlushContext(ctx, itemHandle);
    release_primary_storage_key(ctx, &primaryHandle, is_persistent);
    return rc;
}

TSS2_RC tpm_engine_unseal_key(ESYS_CONTEXT *ctx,
                             const uint8_t *auth, size_t auth_len,
                             bool bind_pcr7,
                             const TPM2B_PRIVATE *in_priv, const TPM2B_PUBLIC *in_pub,
                             uint8_t *out_key, size_t *out_key_len) {
    return tpm_engine_unseal_key_pcr7_list(ctx, auth, auth_len,
                                           bind_pcr7, NULL, 0,
                                           in_priv, in_pub, out_key, out_key_len);
}

TSS2_RC tpm_engine_configure_da(ESYS_CONTEXT *ctx,
                               uint32_t max_tries, uint32_t recovery_time, uint32_t lockout_recovery) {
    if (!ctx) return TSS2_ESYS_RC_BAD_REFERENCE;
    return Esys_DictionaryAttackParameters(
        ctx,
        ESYS_TR_RH_LOCKOUT,
        ESYS_TR_PASSWORD,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        max_tries,
        recovery_time,
        lockout_recovery
    );
}

TSS2_RC tpm_engine_reset_da_lockout(ESYS_CONTEXT *ctx) {
    if (!ctx) return TSS2_ESYS_RC_BAD_REFERENCE;
    return Esys_DictionaryAttackLockReset(
        ctx,
        ESYS_TR_RH_LOCKOUT,
        ESYS_TR_PASSWORD,
        ESYS_TR_NONE,
        ESYS_TR_NONE
    );
}

bool tpm_engine_sysfs_present(void) {
    FILE *f_ver = fopen("/sys/class/tpm/tpm0/tpm_version_major", "re");
    if (f_ver) {
        char buf[16] = {0};
        bool is_v2 = false;
        if (fgets(buf, sizeof(buf), f_ver) != NULL) {
            char *endptr = NULL;
            long ver = strtol(buf, &endptr, 10);
            is_v2 = (endptr != buf && ver == 2);
        }
        fclose(f_ver);
        if (is_v2) return true;
    }
    struct stat st;
    if (stat("/dev/tpmrm0", &st) == 0 && S_ISCHR(st.st_mode)) {
        return true;
    }
    return false;
}

void tpm_engine_detect_sysfs_hardware(const char *mfg, const char *vendor_str, tpm_pin_status_t *status) {
    if (!status) return;

    const char *safe_mfg = mfg ? mfg : "";
    const char *safe_vendor = vendor_str ? vendor_str : "";

    if (strcmp(safe_mfg, "IBM") == 0 || strstr(safe_vendor, "SW TPM") || strstr(safe_vendor, "SW   TPM")) {
        snprintf(status->hardware_type, sizeof(status->hardware_type),
                 "Software TPM 2.0 Emulator (swtpm)");
        return;
    }

    /* Architecture Detection: Microsoft Pluton vs AMD PSP vs Intel PTT vs dTPM */
    bool is_pluton = false;
    bool is_amd = false;
    bool is_intel = false;
    bool is_crb = false;

    FILE *f_hid = fopen("/sys/class/tpm/tpm0/device/firmware_node/hid", "re");
    char hid[64] = {0};
    if (f_hid) {
        if (fgets(hid, sizeof(hid), f_hid)) {
            char *nl = strchr(hid, '\n');
            if (nl) *nl = '\0';
        }
        fclose(f_hid);
    }

    char driver_link[256] = {0};
    ssize_t rlen = readlink("/sys/class/tpm/tpm0/device/driver", driver_link, sizeof(driver_link) - 1);
    if (rlen > 0) {
        driver_link[rlen] = '\0';
        if (strstr(driver_link, "crb")) is_crb = true;
    }

    char cpu_model[128] = {0};
    FILE *f_cpu = fopen("/proc/cpuinfo", "re");
    if (f_cpu) {
        char line[256];
        while (fgets(line, sizeof(line), f_cpu)) {
            if (strncmp(line, "model name", 10) == 0) {
                char *colon = strchr(line, ':');
                if (colon) {
                    const char *val = colon + 1;
                    while (*val == ' ' || *val == '\t') val++;
                    snprintf(cpu_model, sizeof(cpu_model), "%s", val);
                    char *nl = strchr(cpu_model, '\n');
                    if (nl) *nl = '\0';
                }
                break;
            }
        }
        fclose(f_cpu);
    }

    if (strcmp(hid, "MSFT0200") == 0 || strstr(safe_vendor, "Pluton") || strstr(safe_vendor, "PLUTON")) {
        is_pluton = true;
    } else if (strcmp(safe_mfg, "AMD") == 0 || ((is_crb || strcmp(hid, "MSFT0101") == 0) && strstr(cpu_model, "AMD"))) {
        is_amd = true;
    } else if (strcmp(safe_mfg, "INTC") == 0 || ((is_crb || strcmp(hid, "MSFT0101") == 0) && strstr(cpu_model, "Intel"))) {
        is_intel = true;
    }

    if (is_pluton) {
        snprintf(status->hardware_type, sizeof(status->hardware_type),
                 "Microsoft Pluton (Silicon-Integrated Security Processor)");
    } else if (is_amd) {
        snprintf(status->hardware_type, sizeof(status->hardware_type),
                 "AMD Platform Security Processor (PSP fTPM 2.0)");
    } else if (is_intel) {
        snprintf(status->hardware_type, sizeof(status->hardware_type),
                 "Intel Platform Trust Technology (PTT fTPM 2.0)");
    } else if (is_crb) {
        snprintf(status->hardware_type, sizeof(status->hardware_type),
                 "Firmware TPM 2.0 (On-Die CRB)");
    } else {
        snprintf(status->hardware_type, sizeof(status->hardware_type),
                 "Discrete Hardware TPM (dTPM 2.0 Chip)");
    }
}

#define EFI_SECURE_BOOT_VAR_PATH "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

int tpm_engine_detect_secure_boot_from_file(const char *efivar_path) {
    if (!efivar_path || efivar_path[0] == '\0') return -1;
    int fd = open(efivar_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t buf[8] = {0};
    size_t total = 0;
    while (total < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);

    if (total < 5) return -1;
    if (buf[4] == 1) return 1;
    if (buf[4] == 0) return 0;
    return -1;
}

int tpm_engine_detect_secure_boot(void) {
    return tpm_engine_detect_secure_boot_from_file(EFI_SECURE_BOOT_VAR_PATH);
}

bool tpm_engine_read_pcr7(ESYS_CONTEXT *ctx, uint8_t out_digest[TPM_PIN_PCR7_DIGEST_LEN]) {
    if (!ctx || !out_digest) return false;

    TPML_PCR_SELECTION pcrSel;
    fill_pcr7_selection(&pcrSel);

    TPML_PCR_SELECTION *pcrSelOut = NULL;
    TPML_DIGEST *pcrValues = NULL;
    UINT32 updateCounter = 0;
    TSS2_RC rc = TSS2_RC_SUCCESS;

    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        pcrSelOut = NULL;
        pcrValues = NULL;
        rc = Esys_PCR_Read(
            ctx,
            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
            &pcrSel,
            &updateCounter,
            &pcrSelOut,
            &pcrValues
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }

    bool ok = false;
    if (rc == TSS2_RC_SUCCESS && pcrValues && pcrValues->count >= 1 &&
        pcrValues->digests[0].size == TPM_PIN_PCR7_DIGEST_LEN) {
        memcpy(out_digest, pcrValues->digests[0].buffer, TPM_PIN_PCR7_DIGEST_LEN);
        ok = true;
    }

    if (pcrSelOut) Esys_Free(pcrSelOut);
    if (pcrValues) Esys_Free(pcrValues);
    return ok;
}

bool tpm_engine_is_pcr7_populated(ESYS_CONTEXT *ctx, bool *out_populated) {
    if (out_populated) *out_populated = false;
    if (!ctx) return false;

    uint8_t digest[TPM_PIN_PCR7_DIGEST_LEN];
    if (!tpm_engine_read_pcr7(ctx, digest)) {
        return false;
    }

    bool nonzero = false;
    for (size_t i = 0; i < sizeof(digest); i++) {
        if (digest[i] != 0) {
            nonzero = true;
            break;
        }
    }
    if (out_populated) *out_populated = nonzero;
    return true;
}

#define SYSFS_PCR7_SHA256_PATH "/sys/class/tpm/tpm0/pcr-sha256/7"

bool tpm_engine_read_pcr7_from_file(const char *sysfs_path, uint8_t out_digest[TPM_PIN_PCR7_DIGEST_LEN]) {
    if (!sysfs_path || sysfs_path[0] == '\0' || !out_digest) return false;

    int fd = open(sysfs_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }

    char buf[160] = {0};
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';

    while (total > 0 && (buf[total - 1] == '\n' || buf[total - 1] == '\r' ||
                         buf[total - 1] == ' ' || buf[total - 1] == '\t')) {
        buf[--total] = '\0';
    }

    return tpm_pin_parse_hex32(buf, out_digest);
}

bool tpm_engine_read_pcr7_sysfs(uint8_t out_digest[TPM_PIN_PCR7_DIGEST_LEN]) {
    return tpm_engine_read_pcr7_from_file(SYSFS_PCR7_SHA256_PATH, out_digest);
}

bool tpm_engine_is_pcr7_populated_from_file(const char *sysfs_path, bool *out_populated,
                                            char *hex_prefix_out, size_t prefix_sz) {
    if (out_populated) *out_populated = false;
    if (hex_prefix_out && prefix_sz > 0) hex_prefix_out[0] = '\0';

    uint8_t digest[TPM_PIN_PCR7_DIGEST_LEN];
    if (!tpm_engine_read_pcr7_from_file(sysfs_path, digest)) {
        return false;
    }

    bool nonzero = false;
    for (size_t i = 0; i < sizeof(digest); i++) {
        if (digest[i] != 0) {
            nonzero = true;
            break;
        }
    }

    if (hex_prefix_out && prefix_sz > 1) {
        char full_hex[65];
        tpm_pin_format_hex32(digest, full_hex);
        size_t copy_len = (prefix_sz - 1 < 12) ? (prefix_sz - 1) : 12;
        memcpy(hex_prefix_out, full_hex, copy_len);
        hex_prefix_out[copy_len] = '\0';
    }

    if (out_populated) *out_populated = nonzero;
    return true;
}

bool tpm_engine_is_pcr7_populated_sysfs(bool *out_populated, char *hex_prefix_out, size_t prefix_sz) {
    return tpm_engine_is_pcr7_populated_from_file(SYSFS_PCR7_SHA256_PATH, out_populated, hex_prefix_out, prefix_sz);
}

static bool validate_srk_public_area(const TPM2B_PUBLIC *pub) {
    if (!pub) return false;
    const TPMA_OBJECT req_attrs =
        TPMA_OBJECT_RESTRICTED |
        TPMA_OBJECT_DECRYPT |
        TPMA_OBJECT_FIXEDTPM |
        TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN |
        TPMA_OBJECT_USERWITHAUTH;

    bool sym_ok = false;
    if (pub->publicArea.type == TPM2_ALG_ECC) {
        const TPMT_SYM_DEF_OBJECT *sym = &pub->publicArea.parameters.eccDetail.symmetric;
        sym_ok = (sym->algorithm == TPM2_ALG_AES &&
                  sym->keyBits.aes == 128 &&
                  sym->mode.aes == TPM2_ALG_CFB);
    } else if (pub->publicArea.type == TPM2_ALG_RSA) {
        const TPMT_SYM_DEF_OBJECT *sym = &pub->publicArea.parameters.rsaDetail.symmetric;
        sym_ok = (sym->algorithm == TPM2_ALG_AES &&
                  sym->keyBits.aes == 128 &&
                  sym->mode.aes == TPM2_ALG_CFB);
    }
    return sym_ok &&
           pub->publicArea.nameAlg == TPM2_ALG_SHA256 &&
           (pub->publicArea.objectAttributes & req_attrs) == req_attrs;
}

TSS2_RC tpm_engine_probe_persistent_srk(ESYS_CONTEXT *ctx, bool *out_present, bool *out_valid) {
    if (out_present) *out_present = false;
    if (out_valid) *out_valid = false;
    if (!ctx) return TSS2_ESYS_RC_BAD_REFERENCE;

    ESYS_TR pers = ESYS_TR_NONE;
    TSS2_RC rc = Esys_TR_FromTPMPublic(
        ctx,
        TPM_PIN_PERSISTENT_SRK_HANDLE,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        &pers
    );
    if (rc != TSS2_RC_SUCCESS || pers == ESYS_TR_NONE) {
        return rc;
    }

    if (out_present) *out_present = true;

    TPM2B_PUBLIC *pub = NULL;
    rc = Esys_ReadPublic(ctx, pers, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub, NULL, NULL);
    bool valid = (rc == TSS2_RC_SUCCESS && validate_srk_public_area(pub));
    if (pub) Esys_Free(pub);
    Esys_TR_Close(ctx, &pers);

    if (out_valid) *out_valid = valid;
    return rc;
}

TSS2_RC tpm_engine_probe_load_blob(ESYS_CONTEXT *ctx,
                                   const TPM2B_PRIVATE *in_priv, const TPM2B_PUBLIC *in_pub,
                                   bool *out_srk_persistent) {
    if (out_srk_persistent) *out_srk_persistent = false;
    if (!ctx || !in_priv || !in_pub) return TSS2_ESYS_RC_BAD_REFERENCE;

    ESYS_TR primaryHandle = ESYS_TR_NONE;
    bool is_persistent = false;

    ESYS_TR pers = ESYS_TR_NONE;
    TSS2_RC rc = Esys_TR_FromTPMPublic(
        ctx,
        TPM_PIN_PERSISTENT_SRK_HANDLE,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        &pers
    );
    if (rc == TSS2_RC_SUCCESS && pers != ESYS_TR_NONE) {
        TPM2B_PUBLIC *pub = NULL;
        rc = Esys_ReadPublic(ctx, pers, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub, NULL, NULL);
        bool valid = (rc == TSS2_RC_SUCCESS && validate_srk_public_area(pub));
        if (pub) Esys_Free(pub);
        if (valid) {
            primaryHandle = pers;
            is_persistent = true;
        } else {
            Esys_TR_Close(ctx, &pers);
        }
    }

    ESYS_TR itemHandle = ESYS_TR_NONE;
    if (is_persistent) {
        for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
            itemHandle = ESYS_TR_NONE;
            rc = Esys_Load(
                ctx,
                primaryHandle,
                ESYS_TR_PASSWORD,
                ESYS_TR_NONE,
                ESYS_TR_NONE,
                in_priv,
                in_pub,
                &itemHandle
            );
            if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
                break;
            }
            tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
        }
        if (rc == TSS2_RC_SUCCESS) {
            if (out_srk_persistent) *out_srk_persistent = true;
            Esys_FlushContext(ctx, itemHandle);
            release_primary_storage_key(ctx, &primaryHandle, true);
            return TSS2_RC_SUCCESS;
        }
        release_primary_storage_key(ctx, &primaryHandle, true);
        is_persistent = false;
    }

    /* Fall back to transient SRK without evicting persistent handles during read-only probe */
    rc = create_primary_storage_key(ctx, &primaryHandle);
    if (rc != TSS2_RC_SUCCESS) {
        return rc;
    }
    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        itemHandle = ESYS_TR_NONE;
        rc = Esys_Load(
            ctx,
            primaryHandle,
            ESYS_TR_PASSWORD,
            ESYS_TR_NONE,
            ESYS_TR_NONE,
            in_priv,
            in_pub,
            &itemHandle
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }
    if (rc == TSS2_RC_SUCCESS && itemHandle != ESYS_TR_NONE) {
        Esys_FlushContext(ctx, itemHandle);
    }
    release_primary_storage_key(ctx, &primaryHandle, false);
    return rc;
}

TSS2_RC tpm_engine_get_status(ESYS_CONTEXT *ctx, tpm_pin_status_t *status) {
    if (!ctx || !status) return TSS2_ESYS_RC_BAD_REFERENCE;

    status->secure_boot_state = tpm_engine_detect_secure_boot();

    char mfg[32] = {0};
    char vendor_str[64] = {0};

    TPMI_YES_NO moreData = 0;
    TPMS_CAPABILITY_DATA *capData = NULL;
    TSS2_RC rc = TSS2_RC_SUCCESS;

    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        capData = NULL;
        rc = Esys_GetCapability(
            ctx,
            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
            TPM2_CAP_TPM_PROPERTIES,
            TPM2_PT_MANUFACTURER,
            8,
            &moreData,
            &capData
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }

    if (rc != TSS2_RC_SUCCESS) {
        status->tpm_present = false;
        status->tpm_accessible = false;
        return rc;
    }

    status->tpm_present = true;
    status->tpm_accessible = true;

    if (capData) {
        UINT32 count = capData->data.tpmProperties.count;
        for (UINT32 i = 0; i < count; i++) {
            UINT32 prop = capData->data.tpmProperties.tpmProperty[i].property;
            UINT32 val  = capData->data.tpmProperties.tpmProperty[i].value;

            if (prop == TPM2_PT_MANUFACTURER) {
                size_t m_idx = 0;
                for (int shift = 24; shift >= 0; shift -= 8) {
                    unsigned char c = (unsigned char)((val >> shift) & 0xFF);
                    if (c >= 32 && c < 127 && c != '"' && c != '\\') {
                        mfg[m_idx++] = (char)c;
                    }
                }
                mfg[m_idx] = '\0';
            } else if (prop >= TPM2_PT_VENDOR_STRING_1 && prop <= TPM2_PT_VENDOR_STRING_4) {
                size_t cur_len = strlen(vendor_str);
                for (int shift = 24; shift >= 0 && cur_len + 1 < sizeof(vendor_str); shift -= 8) {
                    unsigned char c = (unsigned char)((val >> shift) & 0xFF);
                    if (c >= 32 && c < 127 && c != '"' && c != '\\') {
                        if (c == ' ' && (cur_len == 0 || vendor_str[cur_len - 1] == ' ')) {
                            continue;
                        }
                        vendor_str[cur_len++] = (char)c;
                        vendor_str[cur_len] = '\0';
                    }
                }
            }
        }
        Esys_Free(capData);
    }

    for (int i = (int)strlen(mfg) - 1; i >= 0 && mfg[i] == ' '; i--) mfg[i] = '\0';
    for (int i = (int)strlen(vendor_str) - 1; i >= 0 && vendor_str[i] == ' '; i--) vendor_str[i] = '\0';

    if (mfg[0] == '\0') {
        snprintf(mfg, sizeof(mfg), "TPM 2.0");
    }
    if (vendor_str[0]) {
        snprintf(status->manufacturer, sizeof(status->manufacturer), "%.30s (%.28s)", mfg, vendor_str);
    } else {
        snprintf(status->manufacturer, sizeof(status->manufacturer), "%.60s", mfg);
    }

    /* Query DA lockout and hierarchy auth parameters */
    TPMS_CAPABILITY_DATA *varCap = NULL;
    for (int attempt = 0; attempt <= TPM_TRANSIENT_MAX_RETRIES; attempt++) {
        varCap = NULL;
        rc = Esys_GetCapability(
            ctx,
            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
            TPM2_CAP_TPM_PROPERTIES,
            TPM2_PT_PERMANENT,
            20,
            &moreData,
            &varCap
        );
        if (rc == TSS2_RC_SUCCESS || !tpm_pin_rc_is_transient(rc) || attempt == TPM_TRANSIENT_MAX_RETRIES) {
            break;
        }
        tpm_retry_backoff_ms(50U * (unsigned int)(attempt + 1));
    }
    if (rc == TSS2_RC_SUCCESS && varCap) {
        UINT32 count = varCap->data.tpmProperties.count;
        for (UINT32 i = 0; i < count; i++) {
            UINT32 prop = varCap->data.tpmProperties.tpmProperty[i].property;
            UINT32 val  = varCap->data.tpmProperties.tpmProperty[i].value;
            if (prop == TPM2_PT_PERMANENT) {
                if (val & (1U << 0)) status->owner_auth_set = true;
                if (val & (1U << 2)) status->lockout_auth_set = true;
                if (val & (1U << 9)) status->is_locked_out = true;
            } else if (prop == TPM2_PT_LOCKOUT_COUNTER) {
                status->failed_tries = val;
            } else if (prop == TPM2_PT_MAX_AUTH_FAIL) {
                status->max_tries = val;
            }
        }
        if (status->max_tries > 0 && status->failed_tries >= status->max_tries) {
            status->is_locked_out = true;
        }
        Esys_Free(varCap);
    }

    bool populated = false;
    if (tpm_engine_is_pcr7_populated(ctx, &populated)) {
        status->pcr7_checked = true;
        status->pcr7_populated = populated;
    }

    tpm_engine_detect_sysfs_hardware(mfg, vendor_str, status);

    snprintf(status->bus_encryption, sizeof(status->bus_encryption),
             "Active (AES-128-CFB parameter transit encryption)");

    return TSS2_RC_SUCCESS;
}
