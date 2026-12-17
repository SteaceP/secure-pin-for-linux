#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "tpm_pin.h"

void tpm_pin_zero(void *ptr, size_t size) {
    if (!ptr || size == 0) return;
#if defined(HAVE_EXPLICIT_BZERO) || (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25)))
    explicit_bzero(ptr, size);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (size--) *p++ = 0;
#endif
}

bool tpm_pin_random_bytes(uint8_t *buf, size_t len) {
    if (!buf || len == 0 || len > (size_t)INT_MAX) return false;
    if (RAND_bytes(buf, (int)len) == 1) {
        return true;
    }
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) {
            close(fd);
            return false;
        }
        total += (size_t)n;
    }
    close(fd);
    return true;
}

bool tpm_pin_derive_auth(const char *pin, const uint8_t *salt, size_t salt_len, uint8_t *out_auth, size_t auth_len) {
    if (!pin || !salt || !out_auth || salt_len == 0 || auth_len == 0) return false;
    size_t pin_len = strlen(pin);
    if (pin_len > (size_t)INT_MAX || salt_len > (size_t)INT_MAX || auth_len > (size_t)INT_MAX) {
        return false;
    }
    int ret = PKCS5_PBKDF2_HMAC(
        pin, (int)pin_len,
        salt, (int)salt_len,
        100000,
        EVP_sha256(),
        (int)auth_len,
        out_auth
    );
    return (ret == 1);
}

bool tpm_pin_encrypt_aad(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plaintext, size_t pt_len,
                         uint8_t *ciphertext, uint8_t *tag) {
    if (!key || !iv || !plaintext || !ciphertext || !tag) return false;

    if (aad_len > (size_t)INT_MAX || pt_len > (size_t)INT_MAX) return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    int len = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TPM_PIN_IV_LEN, NULL) != 1) goto cleanup;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto cleanup;

    if (aad && aad_len > 0) {
        int aad_out = 0;
        if (EVP_EncryptUpdate(ctx, NULL, &aad_out, aad, (int)aad_len) != 1) goto cleanup;
    }

    if (pt_len > 0) {
        if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)pt_len) != 1) goto cleanup;
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &final_len) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TPM_PIN_TAG_LEN, tag) != 1) goto cleanup;

    ok = true;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool tpm_pin_decrypt_aad(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ciphertext, size_t ct_len,
                         const uint8_t *tag, uint8_t *plaintext) {
    if (!key || !iv || !ciphertext || !tag || !plaintext) return false;
    if (aad_len > (size_t)INT_MAX || ct_len > (size_t)INT_MAX) return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    int len = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TPM_PIN_IV_LEN, NULL) != 1) goto cleanup;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto cleanup;

    if (aad && aad_len > 0) {
        int aad_out = 0;
        if (EVP_DecryptUpdate(ctx, NULL, &aad_out, aad, (int)aad_len) != 1) goto cleanup;
    }

    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, (int)ct_len) != 1) goto cleanup;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TPM_PIN_TAG_LEN, (void *)tag) != 1) goto cleanup;

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, plaintext + len, &final_len) != 1) {
        /* Authentication tag failed or corrupted data */
        goto cleanup;
    }

    ok = true;

cleanup:
    if (!ok && ct_len > 0) {
        tpm_pin_zero(plaintext, ct_len);
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool tpm_pin_encrypt(const uint8_t *key, const uint8_t *iv,
                     const uint8_t *plaintext, size_t pt_len,
                     uint8_t *ciphertext, uint8_t *tag) {
    return tpm_pin_encrypt_aad(key, iv, NULL, 0, plaintext, pt_len, ciphertext, tag);
}

bool tpm_pin_decrypt(const uint8_t *key, const uint8_t *iv,
                     const uint8_t *ciphertext, size_t ct_len,
                     const uint8_t *tag, uint8_t *plaintext) {
    return tpm_pin_decrypt_aad(key, iv, NULL, 0, ciphertext, ct_len, tag, plaintext);
}

bool tpm_pin_sha256(const uint8_t *data, size_t len, uint8_t out[TPM_PIN_PCR7_DIGEST_LEN]) {
    if (!out || (!data && len > 0)) return false;
    unsigned int md_len = 0;
    if (EVP_Digest(data, len, out, &md_len, EVP_sha256(), NULL) != 1 ||
        md_len != TPM_PIN_PCR7_DIGEST_LEN) {
        return false;
    }
    return true;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool tpm_pin_parse_hex32(const char *hex, uint8_t out[TPM_PIN_PCR7_DIGEST_LEN]) {
    if (!hex || !out) return false;
    if (strlen(hex) != TPM_PIN_PCR7_DIGEST_LEN * 2) return false;
    uint8_t tmp[TPM_PIN_PCR7_DIGEST_LEN];
    for (size_t i = 0; i < TPM_PIN_PCR7_DIGEST_LEN; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        tmp[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(out, tmp, TPM_PIN_PCR7_DIGEST_LEN);
    return true;
}

void tpm_pin_format_hex32(const uint8_t in[TPM_PIN_PCR7_DIGEST_LEN], char out[65]) {
    static const char hex_chars[] = "0123456789ABCDEF";
    if (!out) return;
    if (!in) {
        out[0] = '\0';
        return;
    }
    for (size_t i = 0; i < TPM_PIN_PCR7_DIGEST_LEN; i++) {
        out[i * 2]     = hex_chars[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex_chars[in[i] & 0x0F];
    }
    out[64] = '\0';
}
