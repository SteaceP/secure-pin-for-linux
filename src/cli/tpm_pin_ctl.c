#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <pwd.h>
#include <termios.h>
#include <getopt.h>
#include "tpm_pin.h"

static volatile sig_atomic_t echo_disabled_flag = 0;
static struct termios saved_orig_termios;

static void secret_signal_handler(int sig) {
    if (echo_disabled_flag) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved_orig_termios);
        echo_disabled_flag = 0;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static bool disable_echo(struct termios *orig) {
    if (tcgetattr(STDIN_FILENO, orig) != 0) return false;
    struct termios t = *orig;
    t.c_lflag &= ~(ECHO | ECHOE | ECHOK | ECHONL);
    return (tcsetattr(STDIN_FILENO, TCSANOW, &t) == 0);
}

static void restore_echo(const struct termios *orig) {
    tcsetattr(STDIN_FILENO, TCSANOW, orig);
}

static char *read_secret(const char *prompt) {
    struct termios orig;
    struct sigaction sa, old_int, old_term;
    bool has_int = false;
    bool has_term = false;
    bool echo_changed = false;

    bool is_tty = isatty(STDIN_FILENO);
    if (is_tty) {
        printf("%s", prompt);
        fflush(stdout);
    }

    if (is_tty && disable_echo(&orig)) {
        saved_orig_termios = orig;
        echo_disabled_flag = 1;
        echo_changed = true;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = secret_signal_handler;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGINT, &sa, &old_int) == 0) has_int = true;
        if (sigaction(SIGTERM, &sa, &old_term) == 0) has_term = true;
    }

    char *line = NULL;
    size_t len = 0;
    ssize_t read_bytes = getline(&line, &len, stdin);

    if (is_tty) {
        if (echo_changed) {
            echo_disabled_flag = 0;
            if (has_int) sigaction(SIGINT, &old_int, NULL);
            if (has_term) sigaction(SIGTERM, &old_term, NULL);
            restore_echo(&orig);
        }
        printf("\n");
    }

    if (read_bytes <= 0 || !line) {
        if (line) {
            tpm_pin_zero(line, len);
            free(line);
        }
        return NULL;
    }

    while (read_bytes > 0 && (line[read_bytes - 1] == '\n' || line[read_bytes - 1] == '\r')) {
        line[--read_bytes] = '\0';
    }
    return line;
}

static bool parse_u32_strict(const char *val, uint32_t *out) {
    if (!val || !out || !isdigit((unsigned char)val[0])) return false;
    errno = 0;
    char *endptr = NULL;
    unsigned long parsed = strtoul(val, &endptr, 10);
    if (errno == ERANGE || !endptr || *endptr != '\0' || parsed > (unsigned long)UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)parsed;
    return true;
}

static bool parse_bool_strict(const char *val, bool *out) {
    if (!val || !out) return false;
    if (strcasecmp(val, "true") == 0 || strcmp(val, "1") == 0 ||
        strcasecmp(val, "yes") == 0 || strcasecmp(val, "on") == 0) {
        *out = true;
        return true;
    }
    if (strcasecmp(val, "false") == 0 || strcmp(val, "0") == 0 ||
        strcasecmp(val, "no") == 0 || strcasecmp(val, "off") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool lookup_user_by_name(const char *username, uid_t *uid_out, char *name_out, size_t name_sz) {
    if (!username || !uid_out) return false;
    long init_sz = sysconf(_SC_GETPW_R_SIZE_MAX);
    size_t buf_sz = (init_sz > 0) ? (size_t)init_sz : 1024;
    if (buf_sz < 1024) buf_sz = 1024;

    while (buf_sz <= 65536) {
        char *pbuf = (char *)malloc(buf_sz);
        if (!pbuf) return false;
        struct passwd pwd_s;
        struct passwd *pw = NULL;
        int rc = getpwnam_r(username, &pwd_s, pbuf, buf_sz, &pw);
        if (rc == 0 && pw) {
            *uid_out = pw->pw_uid;
            if (name_out && name_sz > 0) snprintf(name_out, name_sz, "%s", pw->pw_name);
            free(pbuf);
            return true;
        }
        free(pbuf);
        if (rc != ERANGE) return false;
        buf_sz *= 2;
    }
    return false;
}

static bool lookup_user_by_uid(uid_t uid, char *name_out, size_t name_sz) {
    long init_sz = sysconf(_SC_GETPW_R_SIZE_MAX);
    size_t buf_sz = (init_sz > 0) ? (size_t)init_sz : 1024;
    if (buf_sz < 1024) buf_sz = 1024;

    while (buf_sz <= 65536) {
        char *pbuf = (char *)malloc(buf_sz);
        if (!pbuf) return false;
        struct passwd pwd_s;
        struct passwd *pw = NULL;
        int rc = getpwuid_r(uid, &pwd_s, pbuf, buf_sz, &pw);
        if (rc == 0 && pw) {
            if (name_out && name_sz > 0) snprintf(name_out, name_sz, "%s", pw->pw_name);
            free(pbuf);
            return true;
        }
        free(pbuf);
        if (rc != ERANGE) return false;
        buf_sz *= 2;
    }
    return false;
}

static void print_json_escaped(const char *s) {
    putchar('"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"' || c == '\\') {
                putchar('\\');
                putchar(c);
            } else if (c == '\n') {
                fputs("\\n", stdout);
            } else if (c == '\r') {
                fputs("\\r", stdout);
            } else if (c == '\t') {
                fputs("\\t", stdout);
            } else if (c < 0x20) {
                printf("\\u%04x", (unsigned int)c);
            } else {
                putchar(c);
            }
        }
    }
    putchar('"');
}

typedef struct {
    const char *id;
    const char *title;
    const char *status; /* "pass", "warn", "fail", "info" */
    char detail[384];
    char remediation[256];
} diag_check_t;

__attribute__((format(printf, 7, 8)))
static void diag_add(diag_check_t *checks, size_t *count, size_t cap,
                     const char *id, const char *title, const char *status,
                     const char *fmt, ...) {
    if (!checks || !count || *count >= cap) return;
    diag_check_t *c = &checks[*count];
    c->id = id;
    c->title = title;
    c->status = status;
    c->remediation[0] = '\0';
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->detail, sizeof(c->detail), fmt, ap);
    va_end(ap);
    (*count)++;
}

__attribute__((format(printf, 8, 9)))
static void diag_add_fix(diag_check_t *checks, size_t *count, size_t cap,
                         const char *id, const char *title, const char *status,
                         const char *remediation, const char *fmt, ...) {
    if (!checks || !count || *count >= cap) return;
    diag_check_t *c = &checks[*count];
    c->id = id;
    c->title = title;
    c->status = status;
    if (remediation && remediation[0] != '\0') {
        snprintf(c->remediation, sizeof(c->remediation), "%s", remediation);
    } else {
        c->remediation[0] = '\0';
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->detail, sizeof(c->detail), fmt, ap);
    va_end(ap);
    (*count)++;
}

static bool query_systemd_polkit_unit(bool *out_private_devices_no, bool *out_rw_tpm_pin) {
    if (out_private_devices_no) *out_private_devices_no = false;
    if (out_rw_tpm_pin) *out_rw_tpm_pin = false;

    const char *systemctl_bin = (access("/usr/bin/systemctl", X_OK) == 0) ? "/usr/bin/systemctl"
                              : (access("/bin/systemctl", X_OK) == 0) ? "/bin/systemctl" : NULL;
    if (!systemctl_bin) return false;

    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) _exit(127);
        if (pfd[1] != STDOUT_FILENO) close(pfd[1]);
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        char *const args[] = {
            (char *)systemctl_bin, "show",
            "-p", "PrivateDevices",
            "-p", "ReadWritePaths",
            "polkit-agent-helper@probe.service", NULL
        };
        char *const envp[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", NULL };
        execve(systemctl_bin, args, envp);
        _exit(127);
    }

    close(pfd[1]);
    char buf[2048] = {0};
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(pfd[0], buf + total, sizeof(buf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(pfd[0]);
    buf[total] = '\0';

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return false;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return false;
    }

    if (out_private_devices_no && strstr(buf, "PrivateDevices=no") != NULL) {
        *out_private_devices_no = true;
    }
    if (out_rw_tpm_pin && strstr(buf, "/var/lib/tpm-pin") != NULL) {
        *out_rw_tpm_pin = true;
    }
    return true;
}

static bool file_contains_string_ci(const char *path, const char *needle) {
    FILE *f = fopen(path, "re");
    if (!f) return false;
    char line[1024];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, needle) != NULL) {
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static bool detect_cosmic_session(void) {
    const char *xdg = getenv("XDG_CURRENT_DESKTOP");
    if (xdg && strcasestr(xdg, "cosmic") != NULL) {
        return true;
    }
    return access("/usr/bin/cosmic-panel", X_OK) == 0;
}

static bool cosmic_panel_has_applet(const char *home_dir, const char *applet_id) {
    if (!home_dir || !home_dir[0] || !applet_id) return false;
    static const char *const files[] = {
        "com.system76.CosmicPanel.Panel/v1/plugins_wings",
        "com.system76.CosmicPanel.Panel/v1/plugins_center",
        "com.system76.CosmicPanel.Dock/v1/plugins_wings",
        "com.system76.CosmicPanel.Dock/v1/plugins_center",
        NULL
    };
    for (size_t i = 0; files[i]; i++) {
        char path[768];
        snprintf(path, sizeof(path), "%s/.config/cosmic/%s", home_dir, files[i]);
        if (file_contains_string_ci(path, applet_id)) {
            return true;
        }
    }
    return false;
}

static bool file_mode_ok_executable_root(const char *path, bool require_setuid,
                                         struct stat *st_out, bool *found_out) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (found_out) *found_out = false;
        return false;
    }
    if (found_out) *found_out = true;
    if (st_out) *st_out = st;
    if (!S_ISREG(st.st_mode)) return false;
    if (st.st_uid != 0) return false;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return false;
    if (require_setuid && (st.st_mode & S_ISUID) == 0) return false;
    return true;
}

static bool ensure_owner_auth_if_needed(const tpm_pin_status_t *status, char **opt_owner_auth) {
    if (!status || !status->owner_auth_set) return true;
    const char *env_oa = secure_getenv("TPM_PIN_OWNER_AUTH");
    if ((opt_owner_auth && *opt_owner_auth) || (env_oa && env_oa[0] != '\0')) {
        return true;
    }
    if (isatty(STDIN_FILENO)) {
        char *secret = read_secret("Enter TPM Owner hierarchy password: ");
        if (secret && secret[0] != '\0') {
            if (opt_owner_auth) {
                *opt_owner_auth = secret;
            }
            setenv("TPM_PIN_OWNER_AUTH", secret, 1);
            if (!opt_owner_auth) {
                tpm_pin_zero(secret, strlen(secret));
                free(secret);
            }
            return true;
        }
        if (secret) {
            tpm_pin_zero(secret, strlen(secret));
            free(secret);
        }
    }
    fprintf(stderr, "Error: TPM Owner hierarchy has an authorization password set (ownerAuthSet). Pass --owner-auth or set TPM_PIN_OWNER_AUTH.\n");
    return false;
}

static void maybe_prompt_lockout_auth(uid_t uid, const tpm_pin_config_t *cfg, char **opt_lockout_auth) {
    if ((opt_lockout_auth && *opt_lockout_auth) || secure_getenv("TPM_PIN_LOCKOUT_AUTH") != NULL) {
        return;
    }
    tpm_pin_status_t st;
    if (tpm_pin_get_user_status(uid, cfg, &st) && st.lockout_auth_set && isatty(STDIN_FILENO)) {
        char *secret = read_secret("Enter TPM Lockout hierarchy password: ");
        if (secret && secret[0] != '\0') {
            if (opt_lockout_auth) {
                *opt_lockout_auth = secret;
            }
            setenv("TPM_PIN_LOCKOUT_AUTH", secret, 1);
            if (!opt_lockout_auth) {
                tpm_pin_zero(secret, strlen(secret));
                free(secret);
            }
        } else if (secret) {
            tpm_pin_zero(secret, strlen(secret));
            free(secret);
        }
    }
}

static bool prepare_pcr7_add_to_config(uid_t uid,
                                       tpm_pin_config_t *cfg,
                                       const uint8_t *explicit_digest,
                                       uint8_t out_digest[TPM_PIN_PCR7_DIGEST_LEN],
                                       bool *out_already_present,
                                       char *err_buf,
                                       size_t err_sz) {
    if (!cfg) return false;
    if (out_already_present) *out_already_present = false;
    if (err_buf && err_sz > 0) err_buf[0] = '\0';

    uint8_t new_digest[TPM_PIN_PCR7_DIGEST_LEN];
    bool have_digest = false;
    if (explicit_digest) {
        memcpy(new_digest, explicit_digest, TPM_PIN_PCR7_DIGEST_LEN);
        have_digest = true;
    } else {
        ESYS_CONTEXT *ctx = NULL;
        if (tpm_engine_init(cfg->tcti_name, &ctx) == TSS2_RC_SUCCESS && ctx) {
            have_digest = tpm_engine_read_pcr7(ctx, new_digest);
            tpm_engine_destroy(&ctx);
        }
        if (!have_digest && cfg->tcti_name[0] == '\0' && secure_getenv("TCTI") == NULL) {
            have_digest = tpm_engine_read_pcr7_sysfs(new_digest);
        }
        if (!have_digest) {
            if (err_buf && err_sz > 0) {
                snprintf(err_buf, err_sz, "Failed to read current SHA-256 PCR 7 digest from TPM or sysfs.");
            }
            return false;
        }
    }

    if (out_digest) {
        memcpy(out_digest, new_digest, TPM_PIN_PCR7_DIGEST_LEN);
    }

    /* Seed from existing sealed digests if config list was empty so prior boot stays authorized */
    if (cfg->pcr7_digest_count == 0) {
        uint8_t existing[TPM_PIN_MAX_PCR7_DIGESTS][TPM_PIN_PCR7_DIGEST_LEN];
        size_t ex_count = tpm_pin_get_user_pcr7_digests(uid, cfg, existing, TPM_PIN_MAX_PCR7_DIGESTS);
        for (size_t i = 0; i < ex_count && cfg->pcr7_digest_count < TPM_PIN_MAX_PCR7_DIGESTS; i++) {
            memcpy(cfg->pcr7_digests[cfg->pcr7_digest_count++], existing[i], TPM_PIN_PCR7_DIGEST_LEN);
        }
    }

    bool already = false;
    for (uint32_t i = 0; i < cfg->pcr7_digest_count; i++) {
        if (memcmp(cfg->pcr7_digests[i], new_digest, TPM_PIN_PCR7_DIGEST_LEN) == 0) {
            already = true;
            break;
        }
    }

    if (out_already_present) *out_already_present = already;
    if (!already) {
        if (cfg->pcr7_digest_count >= TPM_PIN_MAX_PCR7_DIGESTS) {
            if (err_buf && err_sz > 0) {
                snprintf(err_buf, err_sz,
                         "Maximum of %u authorized PCR 7 boot profiles already configured.",
                         TPM_PIN_MAX_PCR7_DIGESTS);
            }
            return false;
        }
        memcpy(cfg->pcr7_digests[cfg->pcr7_digest_count++], new_digest, TPM_PIN_PCR7_DIGEST_LEN);
    }
    cfg->bind_pcr7 = true;
    return true;
}

static void print_usage(const char *prog) {
    printf("Secure PIN for Linux %s (TPM 2.0 Windows Hello–Style PIN)\n\n", TPM_PIN_APP_VERSION);
    printf("Usage:\n");
    printf("  %s status [--json] [--user <username>]\n", prog);
    printf("  %s enroll [--user <username>] [--authorize-pcr7] [--owner-auth <pass> | --owner-auth-stdin]\n", prog);
    printf("  %s change-pin [--user <username>] [--owner-auth <pass> | --owner-auth-stdin]\n", prog);
    printf("  %s sync-keyring [--user <username>] [--owner-auth <pass> | --owner-auth-stdin]\n", prog);
    printf("  %s verify [--user <username>]\n", prog);
    printf("  %s remove [--user <username>]\n", prog);
    printf("  %s list [--json]\n", prog);
    printf("  %s doctor [--json] [--strict] [--user <username>]\n", prog);
    printf("  %s pam <enable|disable [--uninstall]|status>\n", prog);
    printf("  %s pcr7 <list|status|add [--digest <64-hex>]|remove <index|hex>|clear> [--json] [--user <username>]\n", prog);
    printf("  %s da-reset [--lockout-auth <pass> | --lockout-auth-stdin]\n", prog);
    printf("  %s da-config --max-tries <n> --recovery-sec <s> [--lockout-recovery <s>] [--lockout-auth <pass> | --lockout-auth-stdin]\n", prog);
    printf("  %s config list [--json]\n", prog);
    printf("  %s config get <key>\n", prog);
    printf("  %s config set <key> <value>\n", prog);
    printf("  %s --version\n", prog);
}

int main(int argc, char **argv) {
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit rl = {0, 0};
    (void)setrlimit(RLIMIT_CORE, &rl);

    if (getenv("TSS2_LOG") == NULL) {
        setenv("TSS2_LOG", "all+NONE", 0);
    }

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0 || strcmp(argv[1], "version") == 0) {
        printf("tpm-pin-ctl %s\n", TPM_PIN_APP_VERSION);
        return 0;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "help") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    const char *action = argv[1];
    const char *username = NULL;
    char *opt_pin_buf = NULL;
    char *opt_pwd_buf = NULL;
    char *opt_owner_auth = NULL;
    char *opt_lockout_auth = NULL;
    bool opt_owner_auth_stdin = false;
    bool opt_lockout_auth_stdin = false;
    bool json_output = false;
    bool opt_strict = false;
    bool opt_uninstall = false;
    bool opt_authorize_pcr7 = false;
    const char *arg_max_tries = NULL;
    const char *arg_recovery_sec = NULL;
    const char *arg_lockout_recovery = NULL;
    const char *arg_digest = NULL;

    int exit_code = 1;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json_output = true;
        } else if (strcmp(argv[i], "--strict") == 0) {
            opt_strict = true;
        } else if (strcmp(argv[i], "--uninstall") == 0) {
            opt_uninstall = true;
        } else if (strcmp(argv[i], "--authorize-pcr7") == 0 || strcmp(argv[i], "--keep-pcr7") == 0) {
            opt_authorize_pcr7 = true;
        } else if (strcmp(argv[i], "--user") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --user requires a username argument.\n");
                goto cleanup;
            }
            username = argv[++i];
        } else if (strcmp(argv[i], "--pin") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --pin requires a PIN argument.\n");
                goto cleanup;
            }
            i++;
            fprintf(stderr, "Warning: Passing --pin on the command line exposes secrets in process listings; prefer interactive/stdin input.\n");
            if (opt_pin_buf) {
                tpm_pin_zero(opt_pin_buf, strlen(opt_pin_buf));
                free(opt_pin_buf);
            }
            opt_pin_buf = strdup(argv[i]);
            tpm_pin_zero(argv[i], strlen(argv[i]));
        } else if (strcmp(argv[i], "--password") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --password requires a password argument.\n");
                goto cleanup;
            }
            i++;
            fprintf(stderr, "Warning: Passing --password on the command line exposes secrets in process listings; prefer interactive/stdin input.\n");
            if (opt_pwd_buf) {
                tpm_pin_zero(opt_pwd_buf, strlen(opt_pwd_buf));
                free(opt_pwd_buf);
            }
            opt_pwd_buf = strdup(argv[i]);
            tpm_pin_zero(argv[i], strlen(argv[i]));
        } else if (strcmp(argv[i], "--owner-auth") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --owner-auth requires an authorization password argument.\n");
                goto cleanup;
            }
            i++;
            fprintf(stderr, "Warning: Passing --owner-auth on the command line exposes secrets in process listings; prefer interactive/env input.\n");
            if (opt_owner_auth) {
                tpm_pin_zero(opt_owner_auth, strlen(opt_owner_auth));
                free(opt_owner_auth);
            }
            opt_owner_auth = strdup(argv[i]);
            tpm_pin_zero(argv[i], strlen(argv[i]));
            if (opt_owner_auth) {
                setenv("TPM_PIN_OWNER_AUTH", opt_owner_auth, 1);
            }
        } else if (strcmp(argv[i], "--owner-auth-stdin") == 0) {
            opt_owner_auth_stdin = true;
        } else if (strcmp(argv[i], "--lockout-auth") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --lockout-auth requires an authorization password argument.\n");
                goto cleanup;
            }
            i++;
            fprintf(stderr, "Warning: Passing --lockout-auth on the command line exposes secrets in process listings; prefer interactive/env input.\n");
            if (opt_lockout_auth) {
                tpm_pin_zero(opt_lockout_auth, strlen(opt_lockout_auth));
                free(opt_lockout_auth);
            }
            opt_lockout_auth = strdup(argv[i]);
            tpm_pin_zero(argv[i], strlen(argv[i]));
            if (opt_lockout_auth) {
                setenv("TPM_PIN_LOCKOUT_AUTH", opt_lockout_auth, 1);
            }
        } else if (strcmp(argv[i], "--lockout-auth-stdin") == 0) {
            opt_lockout_auth_stdin = true;
        } else if (strcmp(argv[i], "--max-tries") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --max-tries requires a numeric argument.\n");
                goto cleanup;
            }
            arg_max_tries = argv[++i];
        } else if (strcmp(argv[i], "--recovery-sec") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --recovery-sec requires a numeric argument.\n");
                goto cleanup;
            }
            arg_recovery_sec = argv[++i];
        } else if (strcmp(argv[i], "--lockout-recovery") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --lockout-recovery requires a numeric argument.\n");
                goto cleanup;
            }
            arg_lockout_recovery = argv[++i];
        } else if (strcmp(argv[i], "--digest") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --digest requires a 64-hex SHA-256 PCR 7 digest.\n");
                goto cleanup;
            }
            arg_digest = argv[++i];
        }
    }

    if (opt_owner_auth_stdin && !opt_owner_auth) {
        char *secret = read_secret("Enter TPM Owner hierarchy password: ");
        if (!secret || secret[0] == '\0') {
            fprintf(stderr, "Error: Failed to read non-empty TPM Owner hierarchy password from stdin.\n");
            if (secret) {
                tpm_pin_zero(secret, strlen(secret));
                free(secret);
            }
            goto cleanup;
        }
        opt_owner_auth = secret;
        setenv("TPM_PIN_OWNER_AUTH", opt_owner_auth, 1);
    }

    if (opt_lockout_auth_stdin && !opt_lockout_auth) {
        char *secret = read_secret("Enter TPM Lockout hierarchy password: ");
        if (!secret || secret[0] == '\0') {
            fprintf(stderr, "Error: Failed to read non-empty TPM Lockout hierarchy password from stdin.\n");
            if (secret) {
                tpm_pin_zero(secret, strlen(secret));
                free(secret);
            }
            goto cleanup;
        }
        opt_lockout_auth = secret;
        setenv("TPM_PIN_LOCKOUT_AUTH", opt_lockout_auth, 1);
    }

    uid_t caller_uid = getuid();
    uid_t uid = caller_uid;
    char user_buf[128] = {0};

    if (username) {
        uid_t target_uid = 0;
        if (!lookup_user_by_name(username, &target_uid, user_buf, sizeof(user_buf))) {
            fprintf(stderr, "Error: Unknown user '%s'\n", username);
            goto cleanup;
        }
        if (caller_uid != 0 && target_uid != caller_uid) {
            fprintf(stderr, "Error: Permission denied (only root can target another user).\n");
            goto cleanup;
        }
        uid = target_uid;
        username = user_buf;
    } else {
        if (caller_uid == 0) {
            const char *pkexec_uid = secure_getenv("PKEXEC_UID");
            const char *sudo_uid = secure_getenv("SUDO_UID");
            const char *orig_uid_str = pkexec_uid ? pkexec_uid : sudo_uid;
            if (orig_uid_str && orig_uid_str[0] != '\0') {
                uint32_t parsed_uid = 0;
                if (parse_u32_strict(orig_uid_str, &parsed_uid) && parsed_uid > 0) {
                    if (lookup_user_by_uid((uid_t)parsed_uid, user_buf, sizeof(user_buf))) {
                        uid = (uid_t)parsed_uid;
                        username = user_buf;
                    }
                }
            }
        }
        if (!username && lookup_user_by_uid(uid, user_buf, sizeof(user_buf))) {
            username = user_buf;
        }
    }

    tpm_pin_config_t cfg;
    tpm_pin_config_load(NULL, &cfg);

    if (strcmp(action, "status") == 0) {
        tpm_pin_status_t status;
        tpm_pin_get_user_status(uid, &cfg, &status);
        bool pam_active = pam_manager_is_enabled();
        linux_distro_t distro = pam_manager_detect_distro();

        if (json_output) {
            printf("{\n");
            printf("  \"version\": ");
            print_json_escaped(TPM_PIN_APP_VERSION);
            printf(",\n");
            printf("  \"tpm_present\": %s,\n", status.tpm_present ? "true" : "false");
            printf("  \"tpm_accessible\": %s,\n", status.tpm_accessible ? "true" : "false");
            printf("  \"tpm_manufacturer\": ");
            print_json_escaped(status.manufacturer[0] ? status.manufacturer : "TPM 2.0");
            printf(",\n");
            printf("  \"hardware_type\": ");
            print_json_escaped(status.hardware_type[0] ? status.hardware_type : "TPM 2.0");
            printf(",\n");
            printf("  \"bus_encryption\": ");
            print_json_escaped(status.bus_encryption[0] ? status.bus_encryption : "Active");
            printf(",\n");
            printf("  \"user\": ");
            print_json_escaped(username ? username : "unknown");
            printf(",\n");
            printf("  \"uid\": %u,\n", (unsigned int)uid);
            printf("  \"is_enrolled\": %s,\n", status.is_enrolled ? "true" : "false");
            printf("  \"pcr7_bound\": %s,\n", status.pcr7_bound ? "true" : "false");
            printf("  \"bind_pcr7\": %s,\n", cfg.bind_pcr7 ? "true" : "false");
            printf("  \"is_locked_out\": %s,\n", status.is_locked_out ? "true" : "false");
            printf("  \"failed_tries\": %u,\n", status.failed_tries);
            printf("  \"max_tries\": %u,\n", status.max_tries);
            printf("  \"keyring_pwd_saved\": %s,\n", status.keyring_pwd_saved ? "true" : "false");
            printf("  \"keyring_pwd_stale\": %s,\n", status.keyring_pwd_stale ? "true" : "false");
            printf("  \"owner_auth_set\": %s,\n", status.owner_auth_set ? "true" : "false");
            printf("  \"lockout_auth_set\": %s,\n", status.lockout_auth_set ? "true" : "false");
            printf("  \"secure_boot_state\": %d,\n", status.secure_boot_state);
            printf("  \"pcr7_checked\": %s,\n", status.pcr7_checked ? "true" : "false");
            printf("  \"pcr7_populated\": %s,\n", status.pcr7_populated ? "true" : "false");
            printf("  \"pcr7_match_checked\": %s,\n", status.pcr7_match_checked ? "true" : "false");
            printf("  \"pcr7_matches\": %s,\n", status.pcr7_matches ? "true" : "false");
            printf("  \"pcr7_sealed_count\": %u,\n", status.pcr7_sealed_count);
            printf("  \"pcr7_config_count\": %u,\n", cfg.pcr7_digest_count);
            printf("  \"pcr7_current\": ");
            print_json_escaped(status.pcr7_current_hex);
            printf(",\n");
            printf("  \"pam_enabled\": %s,\n", pam_active ? "true" : "false");
            printf("  \"distro\": ");
            print_json_escaped(pam_manager_distro_name(distro));
            printf(",\n");
            printf("  \"digits_only\": %s,\n", cfg.digits_only ? "true" : "false");
            printf("  \"min_length\": %u,\n", cfg.min_length);
            printf("  \"max_length\": %u,\n", cfg.max_length);
            printf("  \"disallow_simple_pins\": %s,\n", cfg.disallow_simple_pins ? "true" : "false");
            printf("  \"da_max_tries\": %u,\n", cfg.da_max_tries);
            printf("  \"da_recovery_time\": %u,\n", cfg.da_recovery_time);
            printf("  \"da_lockout_recovery\": %u,\n", cfg.da_lockout_recovery);
            printf("  \"enable_login\": %s,\n", cfg.enable_login ? "true" : "false");
            printf("  \"enable_lockscreen\": %s,\n", cfg.enable_lockscreen ? "true" : "false");
            printf("  \"enable_sudo\": %s,\n", cfg.enable_sudo ? "true" : "false");
            printf("  \"enable_polkit\": %s,\n", cfg.enable_polkit ? "true" : "false");
            printf("  \"enable_keyring_unlock\": %s\n", cfg.enable_keyring_unlock ? "true" : "false");
            printf("}\n");
        } else {
            const char *tpm_state_str = "Not Found";
            if (status.tpm_present && status.tpm_accessible) {
                tpm_state_str = "Detected & Ready";
            } else if (status.tpm_present) {
                tpm_state_str = "Detected (Hardware protected — run with sudo or activate PAM)";
            }
            printf("=== Secure PIN for Linux v%s Status ===\n", TPM_PIN_APP_VERSION);
            printf("TPM 2.0 Device:         %s\n", tpm_state_str);
            printf("Hardware Security:      %s\n", status.hardware_type[0] ? status.hardware_type : "TPM 2.0");
            printf("Bus Protection:         %s\n", status.bus_encryption[0] ? status.bus_encryption : "Active");
            printf("Target User:            %s (UID: %u)\n", username ? username : "unknown", (unsigned int)uid);
            printf("PIN Enrolled:           %s\n", status.is_enrolled ? "Yes" : "No");
            const char *kr_str = "None";
            if (status.keyring_pwd_saved) {
                kr_str = status.keyring_pwd_stale
                         ? "Configured (STALE — run: sudo tpm-pin-ctl sync-keyring)"
                         : "Configured";
            }
            const char *sb_str = (status.secure_boot_state == 1) ? "Enabled"
                               : (status.secure_boot_state == 0) ? "Disabled"
                               : "Unavailable (non-UEFI or restricted)";
            printf("Keyring Auto-Unlock:    %s\n", kr_str);
            char pcr7_bound_buf[64];
            if (!status.pcr7_bound) {
                snprintf(pcr7_bound_buf, sizeof(pcr7_bound_buf), "Not bound");
            } else if (status.pcr7_sealed_count > 1) {
                snprintf(pcr7_bound_buf, sizeof(pcr7_bound_buf), "Bound (%u boot profiles)", status.pcr7_sealed_count);
            } else {
                snprintf(pcr7_bound_buf, sizeof(pcr7_bound_buf), "Bound");
            }
            const char *pcr7_match_str = "";
            if (status.is_enrolled && status.pcr7_bound && status.pcr7_match_checked) {
                pcr7_match_str = status.pcr7_matches
                                 ? ", policy matched"
                                 : ", MISMATCH — current boot PCR 7 not authorized";
            }
            printf("Secure Boot PCR 7:      %s (UEFI Secure Boot: %s%s%s)\n",
                   pcr7_bound_buf,
                   sb_str,
                   status.pcr7_checked ? (status.pcr7_populated ? ", PCR 7 populated" : ", PCR 7 empty") : "",
                   pcr7_match_str);
            printf("PAM Integration:        %s (Detected Distro: %s)\n",
                   pam_active ? "Active" : "Inactive (Run: sudo tpm-pin-ctl pam enable)",
                   pam_manager_distro_name(distro));
            printf("PIN Policy:             %s (Length: %u - %u, Simple PINs: %s)\n",
                   cfg.digits_only ? "Digits-only" : "Alphanumeric",
                   cfg.min_length, cfg.max_length,
                   cfg.disallow_simple_pins ? "Blocked" : "Allowed");
            printf("Enabled Scopes:         login=%s, lockscreen=%s, sudo=%s, polkit=%s, keyring=%s\n",
                   cfg.enable_login ? "on" : "off",
                   cfg.enable_lockscreen ? "on" : "off",
                   cfg.enable_sudo ? "on" : "off",
                   cfg.enable_polkit ? "on" : "off",
                   cfg.enable_keyring_unlock ? "on" : "off");
            printf("TPM DA Lockout Max:     %u failed attempts (cooldown: %u sec, lockout recovery: %u sec)\n",
                   cfg.da_max_tries, cfg.da_recovery_time, cfg.da_lockout_recovery);
            if (status.tpm_present && status.tpm_accessible) {
                printf("TPM Hardware DA State:  %s (%u / %u failed tries)\n",
                       status.is_locked_out ? "LOCKED OUT" : "Ready",
                       status.failed_tries, status.max_tries);
                if (status.owner_auth_set || status.lockout_auth_set) {
                    printf("TPM Hierarchy Auth:     owner=%s, lockout=%s\n",
                           status.owner_auth_set ? "SET" : "clear",
                           status.lockout_auth_set ? "SET" : "clear");
                }
            }
        }
        exit_code = 0;
        goto cleanup;
    }

    if (strcmp(action, "enroll") == 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
            goto cleanup;
        }
        tpm_pin_status_t status;
        if (tpm_pin_get_user_status(uid, &cfg, &status)) {
            if (!status.tpm_present) {
                fprintf(stderr, "Error: TPM 2.0 device was not detected on this system.\n");
                fprintf(stderr, "Cannot enroll a hardware-backed PIN without a functional TPM 2.0.\n");
                goto cleanup;
            }
            if (!status.tpm_accessible) {
                fprintf(stderr, "Error: TPM 2.0 device is present, but permission was denied (/dev/tpmrm0).\n");
                fprintf(stderr, "Run with sudo/pkexec to access the TPM device.\n");
                goto cleanup;
            }
            if (!ensure_owner_auth_if_needed(&status, &opt_owner_auth)) {
                goto cleanup;
            }
        }

        tpm_pin_config_t enroll_cfg = cfg;
        bool should_save_pcr7_cfg = false;
        if (opt_authorize_pcr7) {
            char pcr7_err[256] = {0};
            if (!prepare_pcr7_add_to_config(uid, &enroll_cfg, NULL, NULL, NULL, pcr7_err, sizeof(pcr7_err))) {
                fprintf(stderr, "Error: %s\n", pcr7_err[0] ? pcr7_err : "Failed to authorize current boot PCR 7 profile.");
                goto cleanup;
            }
            should_save_pcr7_cfg = true;
        } else if (cfg.bind_pcr7 && status.is_enrolled && status.pcr7_bound &&
                   status.pcr7_match_checked && !status.pcr7_matches &&
                   isatty(STDIN_FILENO)) {
            uint8_t existing_pcr7[TPM_PIN_MAX_PCR7_DIGESTS][TPM_PIN_PCR7_DIGEST_LEN];
            size_t existing_cnt = tpm_pin_get_user_pcr7_digests(uid, &cfg, existing_pcr7, TPM_PIN_MAX_PCR7_DIGESTS);
            if (existing_cnt > 0 || cfg.pcr7_digest_count > 0) {
                printf("Current boot PCR 7 differs from your previously sealed boot profile.\n");
                printf("Keep previous boot profile(s) alongside this boot? [Y/n]: ");
                fflush(stdout);
                char ans[32] = {0};
                if (fgets(ans, sizeof(ans), stdin)) {
                    char *p = ans;
                    while (*p == ' ' || *p == '\t') p++;
                    if (*p != 'n' && *p != 'N') {
                        char pcr7_err[256] = {0};
                        if (!prepare_pcr7_add_to_config(uid, &enroll_cfg, NULL, NULL, NULL, pcr7_err, sizeof(pcr7_err))) {
                            fprintf(stderr, "Error: %s\n", pcr7_err[0] ? pcr7_err : "Failed to preserve PCR 7 profile.");
                            goto cleanup;
                        }
                        should_save_pcr7_cfg = true;
                    }
                }
            }
        }

        char *pin = NULL;
        char *pwd = NULL;

        if (opt_pwd_buf) {
            pwd = strdup(opt_pwd_buf);
        } else if (cfg.enable_keyring_unlock) {
            pwd = read_secret("Enter current login password (to seal for keyring auto-unlock): ");
            if (pwd && pwd[0] != '\0') {
                char *confirm_pwd = read_secret("Confirm current login password: ");
                if (!confirm_pwd || strcmp(pwd, confirm_pwd) != 0) {
                    fprintf(stderr, "Error: Login passwords do not match.\n");
                    tpm_pin_zero(pwd, strlen(pwd));
                    free(pwd);
                    pwd = NULL;
                    if (confirm_pwd) {
                        tpm_pin_zero(confirm_pwd, strlen(confirm_pwd));
                        free(confirm_pwd);
                    }
                    goto cleanup;
                }
                tpm_pin_zero(confirm_pwd, strlen(confirm_pwd));
                free(confirm_pwd);
            } else {
                fprintf(stderr, "Note: No login password provided; keyring auto-unlock will not be sealed.\n");
            }
        }

        if (pwd && pwd[0] != '\0' && username) {
            int pw_res = tpm_pin_verify_system_password(username, pwd);
            if (pw_res == 0) {
                fprintf(stderr, "Error: Current login password is incorrect.\n");
                tpm_pin_zero(pwd, strlen(pwd));
                free(pwd);
                goto cleanup;
            } else if (pw_res < 0) {
                fprintf(stderr, "Note: Local shadow hash unavailable for user '%s'; skipping local login password check.\n",
                        username);
            }
        }

        if (opt_pin_buf) {
            pin = strdup(opt_pin_buf);
        } else {
            pin = read_secret("Enter new PIN: ");
            char *confirm = read_secret("Confirm new PIN: ");
            if (!confirm || !pin || strcmp(pin, confirm) != 0) {
                fprintf(stderr, "Error: PINs do not match.\n");
                if (pin) { tpm_pin_zero(pin, strlen(pin)); free(pin); }
                if (confirm) { tpm_pin_zero(confirm, strlen(confirm)); free(confirm); }
                if (pwd) { tpm_pin_zero(pwd, strlen(pwd)); free(pwd); }
                goto cleanup;
            }
            tpm_pin_zero(confirm, strlen(confirm));
            free(confirm);
        }

        char err[256];
        if (!tpm_pin_validate_pin(pin, &cfg, err, sizeof(err))) {
            fprintf(stderr, "Policy Error: %s\n", err);
            if (pin) { tpm_pin_zero(pin, strlen(pin)); free(pin); }
            if (pwd) {
                tpm_pin_zero(pwd, strlen(pwd));
                free(pwd);
            }
            goto cleanup;
        }

        printf("Sealing PIN into TPM 2.0...\n");
        bool ok = tpm_pin_enroll_user(uid, pin, pwd, &enroll_cfg);

        tpm_pin_zero(pin, strlen(pin));
        free(pin);
        if (pwd) {
            tpm_pin_zero(pwd, strlen(pwd));
            free(pwd);
        }

        if (ok) {
            if (should_save_pcr7_cfg) {
                if (!tpm_pin_config_save(NULL, &enroll_cfg)) {
                    fprintf(stderr, "Warning: PIN enrolled in TPM, but failed to update pcr7_digests in configuration file.\n");
                }
            }
            printf("Success: PIN successfully enrolled and bound to TPM 2.0!\n");
            if (enroll_cfg.bind_pcr7 && enroll_cfg.pcr7_digest_count >= 2) {
                printf("Authorized %u PCR 7 boot profiles in TPM PolicyOR.\n", enroll_cfg.pcr7_digest_count);
            }
            exit_code = 0;
        } else {
            fprintf(stderr, "Error: Failed to enroll PIN into TPM 2.0.\n");
        }
        goto cleanup;
    }

    if (strcmp(action, "change-pin") == 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
            goto cleanup;
        }
        tpm_pin_status_t status;
        if (tpm_pin_get_user_status(uid, &cfg, &status)) {
            if (!status.tpm_present) {
                fprintf(stderr, "Error: TPM 2.0 device was not detected on this system.\n");
                goto cleanup;
            }
            if (!status.tpm_accessible) {
                fprintf(stderr, "Error: TPM 2.0 device is present, but permission was denied (/dev/tpmrm0).\n");
                goto cleanup;
            }
            if (!ensure_owner_auth_if_needed(&status, &opt_owner_auth)) {
                goto cleanup;
            }
        }
        if (!tpm_pin_user_is_enrolled(uid, &cfg)) {
            fprintf(stderr, "Error: No enrolled PIN found for user %s. Run 'enroll' first.\n",
                    username ? username : "unknown");
            goto cleanup;
        }

        char *old_pin = read_secret("Enter current PIN: ");
        if (!old_pin || old_pin[0] == '\0') {
            fprintf(stderr, "Error: Current PIN is required.\n");
            if (old_pin) { tpm_pin_zero(old_pin, strlen(old_pin)); free(old_pin); }
            goto cleanup;
        }

        char *new_pin = NULL;
        if (opt_pin_buf) {
            new_pin = strdup(opt_pin_buf);
        } else {
            new_pin = read_secret("Enter new PIN: ");
            char *confirm = read_secret("Confirm new PIN: ");
            if (!confirm || !new_pin || strcmp(new_pin, confirm) != 0) {
                fprintf(stderr, "Error: New PINs do not match.\n");
                tpm_pin_zero(old_pin, strlen(old_pin)); free(old_pin);
                if (new_pin) { tpm_pin_zero(new_pin, strlen(new_pin)); free(new_pin); }
                if (confirm) { tpm_pin_zero(confirm, strlen(confirm)); free(confirm); }
                goto cleanup;
            }
            tpm_pin_zero(confirm, strlen(confirm));
            free(confirm);
        }

        if (!new_pin) {
            tpm_pin_zero(old_pin, strlen(old_pin));
            free(old_pin);
            goto cleanup;
        }

        char err[256];
        if (!tpm_pin_validate_pin(new_pin, &cfg, err, sizeof(err))) {
            fprintf(stderr, "Policy Error: %s\n", err);
            tpm_pin_zero(old_pin, strlen(old_pin)); free(old_pin);
            tpm_pin_zero(new_pin, strlen(new_pin)); free(new_pin);
            goto cleanup;
        }

        if (opt_pwd_buf && opt_pwd_buf[0] != '\0' && cfg.enable_keyring_unlock && username) {
            int pw_res = tpm_pin_verify_system_password(username, opt_pwd_buf);
            if (pw_res == 0) {
                fprintf(stderr, "Error: Current login password is incorrect.\n");
                tpm_pin_zero(old_pin, strlen(old_pin)); free(old_pin);
                tpm_pin_zero(new_pin, strlen(new_pin)); free(new_pin);
                goto cleanup;
            } else if (pw_res < 0) {
                fprintf(stderr, "Note: Local shadow hash unavailable for user '%s'; skipping local login password check.\n",
                        username);
            }
        }

        printf("Verifying current PIN and re-sealing new PIN into TPM 2.0...\n");
        int tpm_rc = 0;
        bool ok = tpm_pin_change_pin(uid, old_pin, new_pin, opt_pwd_buf, &cfg, &tpm_rc);

        tpm_pin_zero(old_pin, strlen(old_pin));
        free(old_pin);
        tpm_pin_zero(new_pin, strlen(new_pin));
        free(new_pin);

        if (ok) {
            printf("Success: PIN successfully changed and re-sealed in TPM 2.0!\n");
            exit_code = 0;
        } else if (tpm_pin_rc_is_lockout((uint32_t)tpm_rc)) {
            fprintf(stderr, "Error: TPM Dictionary Attack lockout is active. Reset lockout or wait for cooldown.\n");
        } else if (tpm_pin_rc_is_policy_fail((uint32_t)tpm_rc)) {
            fprintf(stderr, "Error: Secure Boot (PCR 7) state changed. Re-enroll your PIN using 'enroll'.\n");
        } else if (tpm_rc != 0) {
            fprintf(stderr, "Error: Failed to verify current PIN or re-seal (TPM code: 0x%x).\n", tpm_rc);
        } else {
            fprintf(stderr, "Error: Current PIN is invalid or does not match policy format.\n");
        }
        goto cleanup;
    }

    if (strcmp(action, "sync-keyring") == 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
            goto cleanup;
        }
        if (!cfg.enable_keyring_unlock) {
            fprintf(stderr, "Error: Keyring auto-unlock is currently disabled in configuration.\n");
            goto cleanup;
        }
        tpm_pin_status_t status;
        if (tpm_pin_get_user_status(uid, &cfg, &status)) {
            if (!status.tpm_present) {
                fprintf(stderr, "Error: TPM 2.0 device was not detected on this system.\n");
                goto cleanup;
            }
            if (!status.tpm_accessible) {
                fprintf(stderr, "Error: TPM 2.0 device is present, but permission was denied (/dev/tpmrm0).\n");
                goto cleanup;
            }
            if (!ensure_owner_auth_if_needed(&status, &opt_owner_auth)) {
                goto cleanup;
            }
        }
        if (!tpm_pin_user_is_enrolled(uid, &cfg)) {
            fprintf(stderr, "Error: No enrolled PIN found for user %s. Run 'enroll' first.\n",
                    username ? username : "unknown");
            goto cleanup;
        }

        char *pin = opt_pin_buf ? strdup(opt_pin_buf) : read_secret("Enter current PIN: ");
        if (!pin || pin[0] == '\0') {
            fprintf(stderr, "Error: Current PIN is required.\n");
            if (pin) { tpm_pin_zero(pin, strlen(pin)); free(pin); }
            goto cleanup;
        }

        char *pwd = NULL;
        if (opt_pwd_buf) {
            pwd = strdup(opt_pwd_buf);
        } else {
            pwd = read_secret("Enter current login password: ");
            if (pwd && pwd[0] != '\0') {
                char *confirm_pwd = read_secret("Confirm current login password: ");
                if (!confirm_pwd || strcmp(pwd, confirm_pwd) != 0) {
                    fprintf(stderr, "Error: Login passwords do not match.\n");
                    tpm_pin_zero(pin, strlen(pin)); free(pin);
                    tpm_pin_zero(pwd, strlen(pwd)); free(pwd);
                    if (confirm_pwd) { tpm_pin_zero(confirm_pwd, strlen(confirm_pwd)); free(confirm_pwd); }
                    goto cleanup;
                }
                tpm_pin_zero(confirm_pwd, strlen(confirm_pwd));
                free(confirm_pwd);
            }
        }

        if (!pwd || pwd[0] == '\0') {
            fprintf(stderr, "Error: Current login password is required to sync keyring auto-unlock.\n");
            tpm_pin_zero(pin, strlen(pin)); free(pin);
            if (pwd) { tpm_pin_zero(pwd, strlen(pwd)); free(pwd); }
            goto cleanup;
        }

        if (username) {
            int pw_res = tpm_pin_verify_system_password(username, pwd);
            if (pw_res == 0) {
                fprintf(stderr, "Error: Current login password is incorrect.\n");
                tpm_pin_zero(pin, strlen(pin)); free(pin);
                tpm_pin_zero(pwd, strlen(pwd)); free(pwd);
                goto cleanup;
            } else if (pw_res < 0) {
                fprintf(stderr, "Note: Local shadow hash unavailable for user '%s'; skipping local login password check.\n",
                        username);
            }
        }

        printf("Verifying PIN and re-sealing login password in TPM 2.0...\n");
        int tpm_rc = 0;
        bool ok = tpm_pin_sync_keyring_password(uid, pin, pwd, &cfg, &tpm_rc);

        tpm_pin_zero(pin, strlen(pin));
        free(pin);
        tpm_pin_zero(pwd, strlen(pwd));
        free(pwd);

        if (ok) {
            printf("Success: Sealed keyring password updated and synced in TPM 2.0!\n");
            exit_code = 0;
        } else if (tpm_pin_rc_is_lockout((uint32_t)tpm_rc)) {
            fprintf(stderr, "Error: TPM Dictionary Attack lockout is active. Reset lockout or wait for cooldown.\n");
        } else if (tpm_pin_rc_is_policy_fail((uint32_t)tpm_rc)) {
            fprintf(stderr, "Error: Secure Boot (PCR 7) state changed. Re-enroll your PIN using 'enroll'.\n");
        } else if (tpm_rc != 0) {
            fprintf(stderr, "Error: Failed to verify current PIN or re-seal keyring password (TPM code: 0x%x).\n", tpm_rc);
        } else {
            fprintf(stderr, "Error: Current PIN is invalid or password length exceeds limit.\n");
        }
        goto cleanup;
    }

    if (strcmp(action, "verify") == 0) {
        if (!tpm_pin_user_is_enrolled(uid, &cfg)) {
            fprintf(stderr, "Verification FAILED: No PIN enrolled for user %s.\n", username ? username : "unknown");
            goto cleanup;
        }

        char *pin = opt_pin_buf ? strdup(opt_pin_buf) : read_secret("Enter PIN to verify: ");
        if (!pin) goto cleanup;

        char unsealed[TPM_PIN_MAX_PASSWORD_LEN] = {0};
        int tpm_rc = 0;
        bool ok = tpm_pin_verify_user(uid, pin, &cfg, unsealed, sizeof(unsealed), &tpm_rc);

        tpm_pin_zero(pin, strlen(pin));
        free(pin);

        bool has_unsealed = (strlen(unsealed) > 0);
        tpm_pin_zero(unsealed, sizeof(unsealed));

        if (ok) {
            printf("Verification SUCCESS: TPM hardware verified the PIN.\n");
            if (has_unsealed) {
                printf("Keyring password successfully unsealed from TPM.\n");
            }
            exit_code = 0;
        } else if (geteuid() != 0 && tpm_rc == 0) {
            fprintf(stderr, "Verification FAILED: Root privileges (sudo) are required to access sealed credential blobs.\n");
        } else if (geteuid() == 0 && tpm_rc == 0) {
            fprintf(stderr, "Verification FAILED: Input does not match current PIN policy format (length or character rules).\n");
        } else if (tpm_pin_rc_is_lockout((uint32_t)tpm_rc)) {
            fprintf(stderr, "Verification FAILED: TPM Dictionary Attack lockout is active (TPM code: 0x%x).\n", tpm_rc);
        } else if (tpm_pin_rc_is_policy_fail((uint32_t)tpm_rc)) {
            fprintf(stderr, "Verification FAILED: Secure Boot (PCR 7) state changed (TPM code: 0x%x). Re-enroll your PIN.\n", tpm_rc);
        } else {
            fprintf(stderr, "Verification FAILED: Invalid PIN (TPM code: 0x%x).\n", tpm_rc);
        }
        goto cleanup;
    }

    if (strcmp(action, "list") == 0) {
        uid_t uids[256];
        size_t count = 0;
        bool is_root = (geteuid() == 0);
        if (is_root) {
            count = tpm_pin_list_enrolled_users(&cfg, uids, sizeof(uids) / sizeof(uids[0]));
        } else if (tpm_pin_user_is_enrolled(uid, &cfg)) {
            uids[0] = uid;
            count = 1;
        }

        if (json_output) {
            printf("[\n");
            for (size_t i = 0; i < count; i++) {
                char uname[128] = {0};
                bool pcr7 = false;
                bool keyring = false;
                (void)lookup_user_by_uid(uids[i], uname, sizeof(uname));
                (void)tpm_pin_get_user_enrollment_flags(uids[i], &cfg, &pcr7, &keyring);
                printf("  {\n");
                printf("    \"user\": ");
                print_json_escaped(uname[0] ? uname : "unknown");
                printf(",\n");
                printf("    \"uid\": %u,\n", (unsigned int)uids[i]);
                printf("    \"pcr7_bound\": %s,\n", pcr7 ? "true" : "false");
                printf("    \"keyring_pwd_saved\": %s\n", keyring ? "true" : "false");
                printf("  }%s\n", (i + 1 < count) ? "," : "");
            }
            printf("]\n");
        } else {
            if (count == 0) {
                printf("No enrolled PIN users found%s.\n",
                       is_root ? "" : " for current user");
            } else {
                printf("%-20s %-10s %-12s %s\n", "USER", "UID", "PCR7_BOUND", "KEYRING_PWD");
                for (size_t i = 0; i < count; i++) {
                    char uname[128] = {0};
                    bool pcr7 = false;
                    bool keyring = false;
                    (void)lookup_user_by_uid(uids[i], uname, sizeof(uname));
                    (void)tpm_pin_get_user_enrollment_flags(uids[i], &cfg, &pcr7, &keyring);
                    printf("%-20s %-10u %-12s %s\n",
                           uname[0] ? uname : "unknown",
                           (unsigned int)uids[i],
                           pcr7 ? "yes" : "no",
                           keyring ? "yes" : "no");
                }
            }
            if (!is_root) {
                printf("Note: Run with sudo to list all users on the system.\n");
            }
        }
        exit_code = 0;
        goto cleanup;
    }

    if (strcmp(action, "doctor") == 0) {
        diag_check_t checks[32];
        size_t nchecks = 0;
        size_t cap = sizeof(checks) / sizeof(checks[0]);

        tpm_pin_status_t status;
        tpm_pin_get_user_status(uid, &cfg, &status);
        bool pam_active = pam_manager_is_enabled();

        /* 1. TPM device presence & accessibility */
        if (!status.tpm_present) {
            diag_add_fix(checks, &nchecks, cap, "tpm_device", "TPM 2.0 Device", "fail",
                         "Verify TPM 2.0 is enabled in UEFI/BIOS firmware and tpm_tis/tpm_crb kernel module is loaded.",
                         "No TPM 2.0 device detected on this system.");
        } else if (status.tpm_accessible) {
            diag_add(checks, &nchecks, cap, "tpm_device", "TPM 2.0 Device", "pass",
                     "%s detected and accessible (%s).",
                     status.manufacturer[0] ? status.manufacturer : "TPM 2.0",
                     status.hardware_type[0] ? status.hardware_type : "Standard TPM 2.0");
        } else if (geteuid() != 0) {
            diag_add(checks, &nchecks, cap, "tpm_device", "TPM 2.0 Device", "pass",
                     "TPM 2.0 detected (%s); /dev/tpmrm0 is root-protected as expected.",
                     status.hardware_type[0] ? status.hardware_type : "Standard TPM 2.0");
        } else {
            diag_add_fix(checks, &nchecks, cap, "tpm_device", "TPM 2.0 Device", "fail",
                         "Check /dev/tpmrm0 permissions and tpm2-tss TCTI configuration.",
                         "TPM 2.0 present in sysfs but failed to initialize TCTI.");
        }

        /* 2. TPM device node permissions & legacy udev rule absence */
        struct stat dst;
        bool has_legacy_udev = (lstat("/etc/udev/rules.d/70-tpm-pin.rules", &dst) == 0);
        struct stat tpm_dev_st;
        bool dev_checked = (stat("/dev/tpmrm0", &tpm_dev_st) == 0 && S_ISCHR(tpm_dev_st.st_mode));
        bool dev_world_writable = (dev_checked && (tpm_dev_st.st_mode & S_IWOTH) != 0);
        if (dev_world_writable) {
            diag_add_fix(checks, &nchecks, cap, "tpm_device_perms", "TPM Device Permission Hardening", "fail",
                         "Remove insecure udev rules granting world write access to /dev/tpmrm0 and run 'sudo tpm-pin-ctl pam enable'.",
                         "/dev/tpmrm0 is world-writable (mode 0%o); unprivileged users can tamper with TPM DA lockout.",
                         (unsigned int)(tpm_dev_st.st_mode & 0777));
        } else if (has_legacy_udev) {
            diag_add_fix(checks, &nchecks, cap, "tpm_device_perms", "TPM Device Permission Hardening", "warn",
                         "Run 'sudo tpm-pin-ctl pam enable' to remove /etc/udev/rules.d/70-tpm-pin.rules.",
                         "Deprecated /etc/udev/rules.d/70-tpm-pin.rules exists.");
        } else if (dev_checked) {
            diag_add(checks, &nchecks, cap, "tpm_device_perms", "TPM Device Permission Hardening", "pass",
                     "/dev/tpmrm0 mode 0%o (uid %u) and no insecure udev overrides present.",
                     (unsigned int)(tpm_dev_st.st_mode & 0777), (unsigned int)tpm_dev_st.st_uid);
        } else {
            diag_add(checks, &nchecks, cap, "tpm_device_perms", "TPM Device Permission Hardening", "pass",
                     "No insecure unprivileged /dev/tpmrm* udev overrides present.");
        }

        /* 3. Per-user software guard & hardware TPM Dictionary Attack lockout */
        uint32_t user_fails = status.is_enrolled ? tpm_pin_get_user_failed_tries(uid, &cfg) : 0;
        uint32_t user_limit = cfg.da_max_tries ? cfg.da_max_tries : 5;
        if (status.tpm_present && status.tpm_accessible) {
            if (status.is_locked_out || user_fails >= user_limit) {
                diag_add_fix(checks, &nchecks, cap, "tpm_da_lockout", "TPM DA Lockout State", "fail",
                             "Run 'sudo tpm-pin-ctl da-reset' or wait for cooldown recovery.",
                             "Lockout active (hardware %u/%u, user guard %u/%u failed attempts).",
                             status.failed_tries, status.max_tries, user_fails, user_limit);
            } else if (status.failed_tries > 0 || user_fails > 0) {
                diag_add_fix(checks, &nchecks, cap, "tpm_da_lockout", "TPM DA Lockout State", "warn",
                             "Wait for cooldown recovery or run 'sudo tpm-pin-ctl da-reset'.",
                             "Failed PIN attempts recorded (hardware %u/%u, user guard %u/%u).",
                             status.failed_tries, status.max_tries, user_fails, user_limit);
            } else {
                diag_add(checks, &nchecks, cap, "tpm_da_lockout", "TPM DA Lockout State", "pass",
                         "Ready (hardware 0/%u, user guard 0/%u failed attempts).",
                         status.max_tries, user_limit);
            }
        } else if (status.tpm_present) {
            if (user_fails >= user_limit) {
                diag_add_fix(checks, &nchecks, cap, "tpm_da_lockout", "TPM DA Lockout State", "fail",
                             "Wait for cooldown recovery or run 'sudo tpm-pin-ctl da-reset'.",
                             "Per-user PIN guard locked out (%u/%u failed attempts).",
                             user_fails, user_limit);
            } else if (user_fails > 0) {
                diag_add_fix(checks, &nchecks, cap, "tpm_da_lockout", "TPM DA Lockout State", "warn",
                             "Wait for cooldown recovery or run 'sudo tpm-pin-ctl da-reset'.",
                             "Per-user guard recorded %u/%u failed attempts (run as admin for hardware DA counter).",
                             user_fails, user_limit);
            } else {
                diag_add(checks, &nchecks, cap, "tpm_da_lockout", "TPM DA Lockout State", "pass",
                         "User guard ready (0/%u failed attempts; run as admin for live hardware DA counters).",
                         user_limit);
            }
        } else {
            diag_add(checks, &nchecks, cap, "tpm_da_lockout", "TPM DA Lockout State", "warn",
                     "Skipped (no TPM device accessible).");
        }

        /* 4. System configuration integrity */
        struct stat cfg_st;
        if (lstat(TPM_PIN_DEFAULT_CONFIG_PATH, &cfg_st) != 0) {
            diag_add(checks, &nchecks, cap, "config_integrity", "System Configuration Integrity", "info",
                     "%s not present; built-in secure defaults active.", TPM_PIN_DEFAULT_CONFIG_PATH);
        } else if (!S_ISREG(cfg_st.st_mode) || cfg_st.st_uid != 0 || (cfg_st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            diag_add_fix(checks, &nchecks, cap, "config_integrity", "System Configuration Integrity", "fail",
                         "Ensure /etc/tpm-pin/config.conf is a regular file owned by root:root with mode 0644.",
                         "%s is a symlink or has unsafe ownership/mode (uid %u, mode 0%o).",
                         TPM_PIN_DEFAULT_CONFIG_PATH, (unsigned int)cfg_st.st_uid, (unsigned int)(cfg_st.st_mode & 0777));
        } else if (status.is_enrolled && !cfg.enable_login && !cfg.enable_lockscreen &&
                   !cfg.enable_sudo && !cfg.enable_polkit) {
            diag_add_fix(checks, &nchecks, cap, "config_integrity", "System Configuration Integrity", "warn",
                         "Enable at least one authentication scope in Secure PIN Settings or via 'sudo tpm-pin-ctl config set'.",
                         "%s verified (mode 0%o), but all PIN authentication scopes are disabled.",
                         TPM_PIN_DEFAULT_CONFIG_PATH, (unsigned int)(cfg_st.st_mode & 0777));
        } else {
            diag_add(checks, &nchecks, cap, "config_integrity", "System Configuration Integrity", "pass",
                     "%s verified (regular root-owned file, mode 0%o, PCR7=%s, min_len=%u).",
                     TPM_PIN_DEFAULT_CONFIG_PATH, (unsigned int)(cfg_st.st_mode & 0777),
                     cfg.bind_pcr7 ? "on" : "off", cfg.min_length);
        }

        /* 5. Setuid verification helper */
        const char *verify_candidates[] = {
#ifdef TPM_PIN_VERIFY_PATH
            TPM_PIN_VERIFY_PATH,
#endif
            "/usr/libexec/tpm-pin-verify",
            "/usr/lib/tpm-pin/tpm-pin-verify",
            "/usr/lib/x86_64-linux-gnu/tpm-pin/tpm-pin-verify",
            "/usr/lib/aarch64-linux-gnu/tpm-pin/tpm-pin-verify",
            "/usr/lib64/tpm-pin-verify",
            "/usr/local/libexec/tpm-pin-verify",
            "/usr/local/lib/tpm-pin/tpm-pin-verify",
            NULL
        };
        const char *found_helper = NULL;
        struct stat helper_st;
        bool helper_found = false;
        bool helper_safe = false;
        for (size_t i = 0; verify_candidates[i]; i++) {
            bool exists = false;
            if (file_mode_ok_executable_root(verify_candidates[i], true, &helper_st, &exists) &&
                (helper_st.st_mode & S_IXOTH) != 0) {
                found_helper = verify_candidates[i];
                helper_found = true;
                helper_safe = true;
                break;
            } else if (exists && !found_helper) {
                found_helper = verify_candidates[i];
                helper_found = true;
            }
        }
        if (helper_safe) {
            diag_add(checks, &nchecks, cap, "tpm_verify_helper", "Lockscreen Setuid Helper", "pass",
                     "%s installed with mode 0%o (root-owned, setuid).",
                     found_helper, (unsigned int)(helper_st.st_mode & 07777));
        } else if (helper_found) {
            diag_add_fix(checks, &nchecks, cap, "tpm_verify_helper", "Lockscreen Setuid Helper", "fail",
                         "Reinstall tpm-pin package or run 'sudo chmod 4755' on tpm-pin-verify owned by root:root.",
                         "%s has unsafe ownership or missing setuid/exec bit (mode 0%o, uid %u).",
                         found_helper, (unsigned int)(helper_st.st_mode & 07777), (unsigned int)helper_st.st_uid);
        } else if (cfg.enable_lockscreen) {
            diag_add_fix(checks, &nchecks, cap, "tpm_verify_helper", "Lockscreen Setuid Helper", "fail",
                         "Install tpm-pin system package so tpm-pin-verify is available for unprivileged lock screens.",
                         "enable_lockscreen=true, but tpm-pin-verify helper was not found in system paths.");
        } else {
            diag_add(checks, &nchecks, cap, "tpm_verify_helper", "Lockscreen Setuid Helper", "warn",
                     "Installed tpm-pin-verify helper not found in standard system paths.");
        }

        /* 6. PAM module binary + live dlopen/dlsym verification */
        const char *pam_candidates[] = {
            "/usr/lib/security/pam_tpm_pin.so",
            "/usr/lib64/security/pam_tpm_pin.so",
            "/usr/lib/x86_64-linux-gnu/security/pam_tpm_pin.so",
            "/usr/lib/aarch64-linux-gnu/security/pam_tpm_pin.so",
            "/lib64/security/pam_tpm_pin.so",
            "/lib/security/pam_tpm_pin.so",
            "/lib/x86_64-linux-gnu/security/pam_tpm_pin.so",
            NULL
        };
        const char *found_pam = NULL;
        struct stat pam_st;
        bool pam_found = false;
        bool pam_safe = false;
        for (size_t i = 0; pam_candidates[i]; i++) {
            bool exists = false;
            if (file_mode_ok_executable_root(pam_candidates[i], false, &pam_st, &exists)) {
                found_pam = pam_candidates[i];
                pam_found = true;
                pam_safe = true;
                break;
            } else if (exists && !found_pam) {
                found_pam = pam_candidates[i];
                pam_found = true;
            }
        }
        if (pam_safe) {
            (void)dlerror();
            void *pam_handle = dlopen(found_pam, RTLD_NOW | RTLD_LOCAL);
            if (!pam_handle) {
                const char *dl_err = dlerror();
                diag_add_fix(checks, &nchecks, cap, "pam_module", "PAM Module Binary", "fail",
                             "Rebuild and reinstall tpm-pin against current system OpenSSL/libtss2/PAM libraries.",
                             "%s failed live dlopen(): %s", found_pam, dl_err ? dl_err : "unknown error");
            } else {
                static const char *const req_syms[] = {
                    "pam_sm_authenticate", "pam_sm_setcred", "pam_sm_acct_mgmt",
                    "pam_sm_open_session", "pam_sm_close_session", "pam_sm_chauthtok", NULL
                };
                const char *missing_sym = NULL;
                for (size_t s = 0; req_syms[s]; s++) {
                    if (!dlsym(pam_handle, req_syms[s])) {
                        missing_sym = req_syms[s];
                        break;
                    }
                }
                dlclose(pam_handle);
                if (missing_sym) {
                    diag_add_fix(checks, &nchecks, cap, "pam_module", "PAM Module Binary", "fail",
                                 "Reinstall tpm-pin package; PAM module is corrupted or incomplete.",
                                 "%s is missing required PAM symbol '%s'.", found_pam, missing_sym);
                } else {
                    diag_add(checks, &nchecks, cap, "pam_module", "PAM Module Binary", "pass",
                             "%s present (mode 0%o, root-owned) and passed live dlopen() + symbol checks.",
                             found_pam, (unsigned int)(pam_st.st_mode & 0777));
                }
            }
        } else if (pam_found) {
            diag_add_fix(checks, &nchecks, cap, "pam_module", "PAM Module Binary", "fail",
                         "Fix ownership/permissions on pam_tpm_pin.so (chown 0:0, chmod 0755).",
                         "%s has unsafe ownership or permissions (mode 0%o, uid %u).",
                         found_pam, (unsigned int)(pam_st.st_mode & 0777), (unsigned int)pam_st.st_uid);
        } else if (pam_active) {
            diag_add_fix(checks, &nchecks, cap, "pam_module", "PAM Module Binary", "fail",
                         "Install tpm-pin or run 'sudo tpm-pin-ctl pam disable' immediately to avoid PAM lookup errors.",
                         "PAM integration is active but pam_tpm_pin.so was not found in system security directories.");
        } else {
            diag_add(checks, &nchecks, cap, "pam_module", "PAM Module Binary", "warn",
                     "pam_tpm_pin.so not found in system PAM security directories.");
        }

        /* 7. Deep PAM stack ordering, jump-offset, password & keyring hook audit */
        pam_audit_result_t pam_audit;
        bool audited = pam_manager_audit(&cfg, &pam_audit);
        if (pam_active) {
            if (!audited || !pam_audit.found_in_auth) {
                diag_add(checks, &nchecks, cap, "pam_integration", "System PAM Integration", "pass",
                         "Enabled for %s.", pam_manager_distro_name(pam_manager_detect_distro()));
            } else if (!pam_audit.before_pam_unix || !pam_audit.has_open_err_ignore || !pam_audit.jump_offset_ok) {
                diag_add_fix(checks, &nchecks, cap, "pam_integration", "System PAM Integration", "fail",
                             "Run 'sudo tpm-pin-ctl pam enable' to repair PAM rule ordering and jump offsets.",
                             "%s", pam_audit.detail);
            } else if (!pam_audit.has_password_hook) {
                diag_add_fix(checks, &nchecks, cap, "pam_integration", "System PAM Integration", "warn",
                             "Run 'sudo tpm-pin-ctl pam enable' to restore the passive password change hook.",
                             "%s", pam_audit.detail);
            } else if (pam_audit.keyring_hook_checked && !pam_audit.keyring_hook_ok) {
                diag_add_fix(checks, &nchecks, cap, "pam_integration", "System PAM Integration", "warn",
                             "Run 'sudo tpm-pin-ctl pam enable' to configure desktop keyring hooks in /etc/pam.d/system-local-login.",
                             "PAM auth/password rules valid in %s, but desktop keyring hook is missing from /etc/pam.d/system-local-login.",
                             pam_audit.auth_file);
            } else {
                diag_add(checks, &nchecks, cap, "pam_integration", "System PAM Integration", "pass",
                         "Enabled for %s (%s).",
                         pam_manager_distro_name(pam_manager_detect_distro()),
                         pam_audit.detail);
            }
        } else if (status.is_enrolled) {
            diag_add_fix(checks, &nchecks, cap, "pam_integration", "System PAM Integration", "warn",
                         "Run 'sudo tpm-pin-ctl pam enable' or enable PAM in Secure PIN Settings.",
                         "PIN is enrolled, but PAM integration is disabled.");
        } else {
            diag_add(checks, &nchecks, cap, "pam_integration", "System PAM Integration", "info",
                     "Disabled (%s).", pam_manager_distro_name(pam_manager_detect_distro()));
        }

        /* 8. Polkit policy & live systemd sandbox drop-in verification */
        if (!cfg.enable_polkit) {
            diag_add(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in", "info",
                     "Polkit PIN authentication is disabled in configuration.");
        } else {
            const char *polkit_policy = "/usr/share/polkit-1/actions/io.github.securepin.policy";
            struct stat pol_st;
            bool policy_bad = (lstat(polkit_policy, &pol_st) == 0 &&
                               (!S_ISREG(pol_st.st_mode) || pol_st.st_uid != 0 ||
                                (pol_st.st_mode & (S_IWGRP | S_IWOTH)) != 0));

            const char *mask_path = "/etc/systemd/system/polkit-agent-helper@.service.d/50-tpm-pin.conf";
            const char *etc_dropin = "/etc/systemd/system/polkit-agent-helper@.service.d/tpm-pin.conf";
            const char *usr_dropin = "/usr/lib/systemd/system/polkit-agent-helper@.service.d/50-tpm-pin.conf";
            const char *lib_dropin = "/lib/systemd/system/polkit-agent-helper@.service.d/50-tpm-pin.conf";
            struct stat mst;
            bool masked = false;
            if (lstat(mask_path, &mst) == 0 && S_ISLNK(mst.st_mode)) {
                char link_target[256];
                ssize_t r = readlink(mask_path, link_target, sizeof(link_target) - 1);
                if (r > 0) {
                    link_target[r] = '\0';
                    if (strcmp(link_target, "/dev/null") == 0) {
                        masked = true;
                    }
                }
            }
            const char *active_dropin = NULL;
            if (access(etc_dropin, R_OK) == 0) {
                active_dropin = etc_dropin;
            } else if (access(usr_dropin, R_OK) == 0) {
                active_dropin = usr_dropin;
            } else if (access(lib_dropin, R_OK) == 0) {
                active_dropin = lib_dropin;
            }

            if (policy_bad) {
                diag_add_fix(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in", "fail",
                             "Reinstall tpm-pin so Polkit action policy is root-owned and non-writable.",
                             "%s has unsafe ownership or permissions.", polkit_policy);
            } else if (masked) {
                diag_add_fix(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in",
                             pam_active ? "warn" : "info",
                             pam_active ? "Run 'sudo tpm-pin-ctl pam enable' to unmask the Polkit drop-in." : "",
                             pam_active
                             ? "Drop-in is masked by /dev/null while PAM is active."
                             : "Drop-in is masked while PAM integration is disabled.");
            } else if (active_dropin) {
                bool has_rw_paths = file_contains_string_ci(active_dropin, "ReadWritePaths");
                bool has_priv_no = file_contains_string_ci(active_dropin, "PrivateDevices=no");
                bool has_dev_allow = file_contains_string_ci(active_dropin, "/dev/tpmrm0");
                if (!has_rw_paths || !has_priv_no || !has_dev_allow) {
                    diag_add_fix(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in", "warn",
                                 "Run 'sudo tpm-pin-ctl pam enable' to update the Polkit systemd drop-in.",
                                 "Drop-in at %s is missing PrivateDevices=no, DeviceAllow=/dev/tpmrm0, or ReadWritePaths.",
                                 active_dropin);
                } else {
                    bool live_priv_no = false, live_rw = false;
                    bool queried = query_systemd_polkit_unit(&live_priv_no, &live_rw);
                    if (queried && (!live_priv_no || !live_rw)) {
                        diag_add_fix(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in", "warn",
                                     "Run 'sudo systemctl daemon-reload' so systemd loads the updated Polkit drop-in.",
                                     "Drop-in at %s exists on disk, but systemd has not loaded PrivateDevices=no / ReadWritePaths yet.",
                                     active_dropin);
                    } else if (queried) {
                        diag_add(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in", "pass",
                                 "Active override at %s loaded by systemd (PrivateDevices=no, ReadWritePaths active).",
                                 active_dropin);
                    } else {
                        diag_add(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in", "pass",
                                 "Active override present at %s.", active_dropin);
                    }
                }
            } else {
                diag_add_fix(checks, &nchecks, cap, "polkit_dropin", "Polkit TPM Sandbox Drop-in", "warn",
                             "Run 'sudo tpm-pin-ctl pam enable' to install the Polkit TPM sandbox drop-in.",
                             "Polkit systemd drop-in not found; graphical pkexec PIN prompts may be blocked.");
            }
        }

        /* 9. Sealed data directory security */
        if (lstat(cfg.data_dir, &dst) != 0) {
            diag_add(checks, &nchecks, cap, "data_dir_perms", "Credential Storage Directory", "info",
                     "%s does not exist yet (created automatically on first PIN enrollment).", cfg.data_dir);
        } else if (!S_ISDIR(dst.st_mode)) {
            diag_add_fix(checks, &nchecks, cap, "data_dir_perms", "Credential Storage Directory", "fail",
                         "Remove symlink/file at data_dir and recreate a root-owned 0755 directory.",
                         "%s is not a real directory (possible symlink or irregular file).", cfg.data_dir);
        } else if ((strcmp(cfg.data_dir, TPM_PIN_DEFAULT_DATA_DIR) == 0 && dst.st_uid != 0) ||
                   (dst.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            diag_add_fix(checks, &nchecks, cap, "data_dir_perms", "Credential Storage Directory", "fail",
                         "Run 'sudo chown 0:0 /var/lib/tpm-pin && sudo chmod 0755 /var/lib/tpm-pin'.",
                         "%s has unsafe ownership or permissions (uid %u, mode 0%o).",
                         cfg.data_dir, (unsigned int)dst.st_uid, (unsigned int)(dst.st_mode & 0777));
        } else {
            diag_add(checks, &nchecks, cap, "data_dir_perms", "Credential Storage Directory", "pass",
                     "%s exists with secure permissions (mode 0%o).",
                     cfg.data_dir, (unsigned int)(dst.st_mode & 0777));
        }

        /* 10. Per-user sealed blob permissions, format, SRK & live TPM load verification */
        tpm_pin_blob_audit_t baudit;
        memset(&baudit, 0, sizeof(baudit));
        if (status.is_enrolled) {
            bool baudit_ok = tpm_pin_audit_user_blob(uid, &cfg, &baudit);
            if (!baudit_ok) {
                diag_add_fix(checks, &nchecks, cap, "blob_integrity", "Sealed Blob & TPM Load", "fail",
                             "Re-enroll your PIN ('sudo tpm-pin-ctl enroll') or fix permissions on /var/lib/tpm-pin.",
                             "%s", baudit.detail);
            } else {
                diag_add(checks, &nchecks, cap, "blob_integrity", "Sealed Blob & TPM Load", "pass",
                         "%s", baudit.detail);
            }
        } else {
            diag_add(checks, &nchecks, cap, "blob_integrity", "Sealed Blob & TPM Load", "info",
                     "Skipped (no PIN enrolled for user '%s').", username ? username : "unknown");
        }

        /* 11. Enrollment & Config sync */
        bool pcr7_cfg_out_of_sync = false;
        if (status.is_enrolled && cfg.bind_pcr7 && status.pcr7_bound && cfg.pcr7_digest_count > 0) {
            uint8_t sealed_digests[TPM_PIN_MAX_PCR7_DIGESTS][TPM_PIN_PCR7_DIGEST_LEN];
            size_t sealed_count = tpm_pin_get_user_pcr7_digests(uid, &cfg, sealed_digests, TPM_PIN_MAX_PCR7_DIGESTS);
            if (sealed_count > 0) {
                for (uint32_t i = 0; i < cfg.pcr7_digest_count; i++) {
                    bool found = false;
                    for (size_t j = 0; j < sealed_count; j++) {
                        if (memcmp(cfg.pcr7_digests[i], sealed_digests[j], TPM_PIN_PCR7_DIGEST_LEN) == 0) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        pcr7_cfg_out_of_sync = true;
                        break;
                    }
                }
            }
        }

        if (!status.is_enrolled) {
            diag_add(checks, &nchecks, cap, "enrollment_sync", "PIN Enrollment & Config Sync", "info",
                     "User '%s' (UID %u) has no PIN enrolled.",
                     username ? username : "unknown", (unsigned int)uid);
        } else if (status.keyring_pwd_stale) {
            diag_add_fix(checks, &nchecks, cap, "enrollment_sync", "PIN Enrollment & Config Sync", "warn",
                         "Run 'sudo tpm-pin-ctl sync-keyring' or click Sync Keyring in Settings.",
                         "Sealed keyring password is out of sync after a login password change.");
        } else if (cfg.bind_pcr7 != status.pcr7_bound) {
            diag_add_fix(checks, &nchecks, cap, "enrollment_sync", "PIN Enrollment & Config Sync", "warn",
                         "Run 'sudo tpm-pin-ctl change-pin' (or Change PIN in Settings) to re-seal with updated PCR 7 policy.",
                         "Config bind_pcr7=%s differs from sealed blob (%s).",
                         cfg.bind_pcr7 ? "true" : "false",
                         status.pcr7_bound ? "bound" : "unbound");
        } else if (pcr7_cfg_out_of_sync) {
            diag_add_fix(checks, &nchecks, cap, "enrollment_sync", "PIN Enrollment & Config Sync", "warn",
                         "Run 'sudo tpm-pin-ctl enroll' (or Change PIN if current boot already matches) to re-seal with all configured PCR 7 profiles.",
                         "Configured pcr7_digests (%u) include boot profile(s) not yet sealed into user '%s' blob.",
                         cfg.pcr7_digest_count, username ? username : "unknown");
        } else if (cfg.enable_keyring_unlock && !status.keyring_pwd_saved) {
            diag_add_fix(checks, &nchecks, cap, "enrollment_sync", "PIN Enrollment & Config Sync", "warn",
                         "Re-enroll PIN ('sudo tpm-pin-ctl enroll') or disable enable_keyring_unlock.",
                         "Keyring auto-unlock is enabled, but no login password is sealed.");
        } else {
            diag_add(checks, &nchecks, cap, "enrollment_sync", "PIN Enrollment & Config Sync", "pass",
                     "User '%s' PIN sealed and in sync (PCR7=%s, Keyring=%s).",
                     username ? username : "unknown",
                     status.pcr7_bound ? "bound" : "off",
                     status.keyring_pwd_saved ? "saved" : "none");
        }

        /* 12. UEFI Secure Boot & PCR 7 integrity (TPM + sysfs SHA-256 PCR 7 probe + policy match) */
        bool pcr7_active = cfg.bind_pcr7 || status.pcr7_bound;
        char pcr7_prefix[16] = {0};
        bool sysfs_pcr7_pop = false;
        bool sysfs_pcr7_ok = tpm_engine_is_pcr7_populated_sysfs(&sysfs_pcr7_pop, pcr7_prefix, sizeof(pcr7_prefix));
        bool pcr7_checked = status.pcr7_checked || sysfs_pcr7_ok;
        bool pcr7_populated = status.pcr7_checked ? status.pcr7_populated : sysfs_pcr7_pop;
        if (pcr7_prefix[0] == '\0' && status.pcr7_current_hex[0] != '\0') {
            snprintf(pcr7_prefix, sizeof(pcr7_prefix), "%.12s", status.pcr7_current_hex);
        }

        bool match_checked = status.pcr7_match_checked || baudit.pcr7_policy_checked;
        bool match_ok = status.pcr7_match_checked ? status.pcr7_matches : baudit.pcr7_policy_matches;
        uint32_t sealed_profiles = status.pcr7_sealed_count ? status.pcr7_sealed_count : baudit.pcr7_sealed_count;
        if (sealed_profiles == 0) sealed_profiles = 1;

        if (status.is_enrolled && status.pcr7_bound && match_checked && !match_ok) {
            diag_add_fix(checks, &nchecks, cap, "secure_boot_pcr7", "UEFI Secure Boot & PCR 7", "fail",
                         "Run 'sudo tpm-pin-ctl pcr7 add && sudo tpm-pin-ctl enroll' to authorize this boot entry alongside existing boot profile(s), or set bind_pcr7=false and re-enroll.",
                         "Current SHA-256 PCR 7 (%s...) does not match any of the %u sealed boot profile(s); PIN authentication will fall back to password.",
                         pcr7_prefix[0] ? pcr7_prefix : "unknown",
                         sealed_profiles);
        } else if (status.secure_boot_state == 1) {
            if (pcr7_checked && !pcr7_populated) {
                diag_add_fix(checks, &nchecks, cap, "secure_boot_pcr7", "UEFI Secure Boot & PCR 7",
                             pcr7_active ? "fail" : "warn",
                             "Disable bind_pcr7 or inspect firmware TPM event log; SHA-256 PCR 7 is unmeasured.",
                             "UEFI Secure Boot is enabled, but SHA-256 PCR 7 currently reads all zeroes.");
            } else if (status.is_enrolled && status.pcr7_bound && match_checked && match_ok) {
                diag_add(checks, &nchecks, cap, "secure_boot_pcr7", "UEFI Secure Boot & PCR 7", "pass",
                         "UEFI Secure Boot is enabled and SHA-256 PCR 7 (%s...) matches sealed policy (%u boot profile%s).",
                         pcr7_prefix[0] ? pcr7_prefix : "verified",
                         sealed_profiles, (sealed_profiles == 1) ? "" : "s");
            } else if (pcr7_checked && pcr7_prefix[0] != '\0') {
                diag_add(checks, &nchecks, cap, "secure_boot_pcr7", "UEFI Secure Boot & PCR 7", "pass",
                         "UEFI Secure Boot is enabled and SHA-256 PCR 7 is populated (%s...).", pcr7_prefix);
            } else {
                diag_add(checks, &nchecks, cap, "secure_boot_pcr7", "UEFI Secure Boot & PCR 7", "pass",
                         "UEFI Secure Boot is enabled%s.",
                         pcr7_checked ? " and PCR 7 is populated" : "");
            }
        } else if (status.secure_boot_state == 0) {
            diag_add_fix(checks, &nchecks, cap, "secure_boot_pcr7", "UEFI Secure Boot & PCR 7",
                         pcr7_active ? "warn" : "info",
                         pcr7_active ? "Enable UEFI Secure Boot in BIOS or set bind_pcr7=false." : "",
                         "UEFI Secure Boot is disabled; PCR 7 binding does not verify signed boot chain.");
        } else {
            diag_add(checks, &nchecks, cap, "secure_boot_pcr7", "UEFI Secure Boot & PCR 7",
                     pcr7_active ? "warn" : "info",
                     "UEFI Secure Boot state unavailable (non-UEFI boot or restricted efivars).");
        }

        /* 13. TPM hierarchy auth status */
        if (status.tpm_present && status.tpm_accessible) {
            if (status.owner_auth_set) {
                diag_add_fix(checks, &nchecks, cap, "tpm_hierarchy_auth", "TPM Hierarchy Authorization", "warn",
                             "Pass --owner-auth-stdin or enter the Owner password in Settings when enrolling/rotating PIN.",
                             "TPM Owner hierarchy has a password set (owner=set, lockout=%s).",
                             status.lockout_auth_set ? "set" : "clear");
            } else if (status.lockout_auth_set) {
                diag_add(checks, &nchecks, cap, "tpm_hierarchy_auth", "TPM Hierarchy Authorization", "info",
                         "Owner hierarchy is clear (enrollment works normally); firmware Lockout hierarchy has auth set (lockout password only needed for da-reset/da-config).");
            } else {
                diag_add(checks, &nchecks, cap, "tpm_hierarchy_auth", "TPM Hierarchy Authorization", "pass",
                         "TPM Owner and Lockout hierarchies use empty authorization as expected.");
            }
        } else if (status.tpm_present) {
            diag_add(checks, &nchecks, cap, "tpm_hierarchy_auth", "TPM Hierarchy Authorization", "info",
                     "Run diagnostics as administrator to check TPM hierarchy authorization flags.");
        }

        /* 14. Keyring PAM module availability */
        if (!cfg.enable_keyring_unlock) {
            diag_add(checks, &nchecks, cap, "keyring_pam", "Desktop Keyring PAM Modules", "info",
                     "Keyring auto-unlock is disabled in configuration.");
        } else {
            const char *gkr_paths[] = {
                "/usr/lib64/security/pam_gnome_keyring.so",
                "/usr/lib/security/pam_gnome_keyring.so",
                "/usr/lib/x86_64-linux-gnu/security/pam_gnome_keyring.so",
                "/usr/lib/aarch64-linux-gnu/security/pam_gnome_keyring.so",
                NULL
            };
            const char *kw_paths[] = {
                "/usr/lib64/security/pam_kwallet5.so",
                "/usr/lib/security/pam_kwallet5.so",
                "/usr/lib/x86_64-linux-gnu/security/pam_kwallet5.so",
                "/usr/lib/aarch64-linux-gnu/security/pam_kwallet5.so",
                NULL
            };
            const char *kw6_paths[] = {
                "/usr/lib64/security/pam_kwallet6.so",
                "/usr/lib/security/pam_kwallet6.so",
                "/usr/lib/x86_64-linux-gnu/security/pam_kwallet6.so",
                "/usr/lib/aarch64-linux-gnu/security/pam_kwallet6.so",
                NULL
            };
            bool has_gkr = false, has_kw = false, has_kw6 = false;
            for (size_t i = 0; gkr_paths[i]; i++) {
                if (access(gkr_paths[i], F_OK) == 0) { has_gkr = true; break; }
            }
            for (size_t i = 0; kw_paths[i]; i++) {
                if (access(kw_paths[i], F_OK) == 0) { has_kw = true; break; }
            }
            for (size_t i = 0; kw6_paths[i]; i++) {
                if (access(kw6_paths[i], F_OK) == 0) { has_kw6 = true; break; }
            }
            if (has_gkr || has_kw || has_kw6) {
                char mods[256] = {0};
                if (has_gkr) {
                    snprintf(mods, sizeof(mods), "pam_gnome_keyring.so");
                }
                if (has_kw) {
                    size_t len = strlen(mods);
                    snprintf(mods + len, sizeof(mods) - len, "%spam_kwallet5.so", len ? ", " : "");
                }
                if (has_kw6) {
                    size_t len = strlen(mods);
                    snprintf(mods + len, sizeof(mods) - len, "%spam_kwallet6.so", len ? ", " : "");
                }
                diag_add(checks, &nchecks, cap, "keyring_pam", "Desktop Keyring PAM Modules", "pass",
                         "Detected: %s.", mods);
            } else {
                diag_add(checks, &nchecks, cap, "keyring_pam", "Desktop Keyring PAM Modules", "info",
                         "None of pam_gnome_keyring.so, pam_kwallet5.so, or pam_kwallet6.so detected (optional).");
            }
        }

        /* 15. Optional COSMIC DE Panel Applet check */
        if (detect_cosmic_session()) {
            bool applet_bin = (access("/usr/bin/tpm-pin-cosmic-applet", X_OK) == 0 ||
                               access("/usr/local/bin/tpm-pin-cosmic-applet", X_OK) == 0);
            bool applet_desk = (access("/usr/share/applications/io.github.securepin.CosmicApplet.desktop", R_OK) == 0 ||
                                access("/usr/local/share/applications/io.github.securepin.CosmicApplet.desktop", R_OK) == 0);
            const char *home_dir = NULL;
            struct passwd pwd_s;
            struct passwd *pw = NULL;
            char pwbuf[1024];
            if (getpwuid_r(uid, &pwd_s, pwbuf, sizeof(pwbuf), &pw) == 0 && pw && pw->pw_dir && pw->pw_dir[0]) {
                home_dir = pw->pw_dir;
            } else if (uid == geteuid()) {
                home_dir = getenv("HOME");
            }
            bool pinned = cosmic_panel_has_applet(home_dir, "io.github.securepin.CosmicApplet");

            if (applet_bin && applet_desk && pinned) {
                diag_add(checks, &nchecks, cap, "cosmic_applet", "COSMIC Panel Applet", "pass",
                         "Installed and pinned to user COSMIC Panel.");
            } else if (applet_bin && applet_desk) {
                diag_add(checks, &nchecks, cap, "cosmic_applet", "COSMIC Panel Applet", "info",
                         "Installed and ready (enable 'Show Applet in COSMIC Panel' in Secure PIN Settings if desired).");
            } else {
                diag_add(checks, &nchecks, cap, "cosmic_applet", "COSMIC Panel Applet", "info",
                         "Optional COSMIC panel applet binary not installed.");
            }
        }

        size_t pass_cnt = 0, warn_cnt = 0, fail_cnt = 0;
        for (size_t i = 0; i < nchecks; i++) {
            if (strcmp(checks[i].status, "pass") == 0) pass_cnt++;
            else if (strcmp(checks[i].status, "warn") == 0) warn_cnt++;
            else if (strcmp(checks[i].status, "fail") == 0) fail_cnt++;
        }

        bool diag_ok = (fail_cnt == 0) && (!opt_strict || warn_cnt == 0);
        if (json_output) {
            printf("{\n");
            printf("  \"version\": ");
            print_json_escaped(TPM_PIN_APP_VERSION);
            printf(",\n");
            printf("  \"user\": ");
            print_json_escaped(username ? username : "unknown");
            printf(",\n");
            printf("  \"uid\": %u,\n", (unsigned int)uid);
            printf("  \"ok\": %s,\n", diag_ok ? "true" : "false");
            printf("  \"pass\": %zu,\n", pass_cnt);
            printf("  \"warn\": %zu,\n", warn_cnt);
            printf("  \"fail\": %zu,\n", fail_cnt);
            printf("  \"checks\": [\n");
            for (size_t i = 0; i < nchecks; i++) {
                printf("    {\n");
                printf("      \"id\": ");
                print_json_escaped(checks[i].id);
                printf(",\n");
                printf("      \"title\": ");
                print_json_escaped(checks[i].title);
                printf(",\n");
                printf("      \"status\": ");
                print_json_escaped(checks[i].status);
                printf(",\n");
                printf("      \"detail\": ");
                print_json_escaped(checks[i].detail);
                if (checks[i].remediation[0] != '\0') {
                    printf(",\n");
                    printf("      \"remediation\": ");
                    print_json_escaped(checks[i].remediation);
                }
                printf("\n");
                printf("    }%s\n", (i + 1 < nchecks) ? "," : "");
            }
            printf("  ]\n");
            printf("}\n");
        } else {
            printf("=== Secure PIN for Linux v%s Diagnostics ===\n", TPM_PIN_APP_VERSION);
            for (size_t i = 0; i < nchecks; i++) {
                const char *tag = "[INFO]";
                if (strcmp(checks[i].status, "pass") == 0) tag = "[PASS]";
                else if (strcmp(checks[i].status, "warn") == 0) tag = "[WARN]";
                else if (strcmp(checks[i].status, "fail") == 0) tag = "[FAIL]";
                printf("%-7s %-30s %s\n", tag, checks[i].title, checks[i].detail);
                if (checks[i].remediation[0] != '\0' &&
                    (strcmp(checks[i].status, "warn") == 0 || strcmp(checks[i].status, "fail") == 0)) {
                    printf("        Fix: %s\n", checks[i].remediation);
                }
            }
            printf("\nSummary: %zu passed, %zu warnings, %zu failures.\n", pass_cnt, warn_cnt, fail_cnt);
        }

        exit_code = diag_ok ? 0 : 1;
        goto cleanup;
    }

    if (strcmp(action, "remove") == 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
            goto cleanup;
        }
        if (tpm_pin_remove_user(uid, &cfg)) {
            printf("PIN enrollment removed for user %s.\n", username ? username : "");
            exit_code = 0;
        } else {
            fprintf(stderr, "No enrolled PIN found for user %s.\n", username ? username : "");
        }
        goto cleanup;
    }

    if (strcmp(action, "pam") == 0) {
        if (argc < 3) {
            printf("Usage: %s pam <enable|disable [--uninstall]|status>\n", argv[0]);
            goto cleanup;
        }
        const char *pam_cmd = argv[2];
        if (strcmp(pam_cmd, "status") == 0) {
            bool active = pam_manager_is_enabled();
            printf("PAM Integration: %s\n", active ? "Enabled" : "Disabled");
            exit_code = active ? 0 : 1;
            goto cleanup;
        } else if (strcmp(pam_cmd, "enable") == 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
                goto cleanup;
            }
            char err[256] = {0};
            if (pam_manager_enable(&cfg, err, sizeof(err))) {
                printf("Success: PAM integration enabled for %s!\n",
                       pam_manager_distro_name(pam_manager_detect_distro()));
                exit_code = 0;
            } else {
                fprintf(stderr, "Failed to enable PAM: %s\n", err[0] ? err : "Unknown error");
            }
            goto cleanup;
        } else if (strcmp(pam_cmd, "disable") == 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
                goto cleanup;
            }
            char err[256] = {0};
            if (pam_manager_disable_ex(opt_uninstall, err, sizeof(err))) {
                printf("Success: PAM integration disabled.\n");
                exit_code = 0;
            } else {
                fprintf(stderr, "Failed to disable PAM: %s\n", err[0] ? err : "Unknown error");
            }
            goto cleanup;
        }
    }

    if (strcmp(action, "pcr7") == 0) {
        const char *sub = (argc >= 3 && argv[2][0] != '-') ? argv[2] : "list";
        if (strcmp(sub, "list") == 0 || strcmp(sub, "status") == 0) {
            tpm_pin_status_t st;
            tpm_pin_get_user_status(uid, &cfg, &st);
            uint8_t sealed_digests[TPM_PIN_MAX_PCR7_DIGESTS][TPM_PIN_PCR7_DIGEST_LEN];
            size_t sealed_count = st.is_enrolled
                                  ? tpm_pin_get_user_pcr7_digests(uid, &cfg, sealed_digests, TPM_PIN_MAX_PCR7_DIGESTS)
                                  : 0;

            if (json_output) {
                printf("{\n");
                printf("  \"user\": ");
                print_json_escaped(username ? username : "unknown");
                printf(",\n");
                printf("  \"uid\": %u,\n", (unsigned int)uid);
                printf("  \"bind_pcr7\": %s,\n", cfg.bind_pcr7 ? "true" : "false");
                printf("  \"pcr7_bound\": %s,\n", st.pcr7_bound ? "true" : "false");
                printf("  \"pcr7_current\": ");
                print_json_escaped(st.pcr7_current_hex);
                printf(",\n");
                printf("  \"pcr7_match_checked\": %s,\n", st.pcr7_match_checked ? "true" : "false");
                printf("  \"pcr7_matches\": %s,\n", st.pcr7_matches ? "true" : "false");
                printf("  \"pcr7_sealed_count\": %u,\n", st.pcr7_sealed_count);
                printf("  \"sealed_digests\": [");
                for (size_t i = 0; i < sealed_count; i++) {
                    char hex[65];
                    tpm_pin_format_hex32(sealed_digests[i], hex);
                    printf("%s\"%s\"", (i > 0) ? ", " : "", hex);
                }
                printf("],\n");
                printf("  \"configured_digests\": [");
                for (uint32_t i = 0; i < cfg.pcr7_digest_count; i++) {
                    char hex[65];
                    tpm_pin_format_hex32(cfg.pcr7_digests[i], hex);
                    printf("%s\"%s\"", (i > 0) ? ", " : "", hex);
                }
                printf("]\n");
                printf("}\n");
            } else {
                printf("Target User:        %s (UID: %u)\n", username ? username : "unknown", (unsigned int)uid);
                printf("bind_pcr7 Config:   %s\n", cfg.bind_pcr7 ? "true" : "false");
                printf("Current PCR 7:      %s\n", st.pcr7_current_hex[0] ? st.pcr7_current_hex : "(unavailable)");
                if (st.is_enrolled && st.pcr7_bound) {
                    const char *mstr = st.pcr7_match_checked
                                       ? (st.pcr7_matches ? "MATCHED" : "MISMATCH (not in sealed policy)")
                                       : "Unknown";
                    printf("Sealed Policy:      Bound (%u profile%s) — %s\n",
                           st.pcr7_sealed_count ? st.pcr7_sealed_count : 1U,
                           (st.pcr7_sealed_count == 1 || st.pcr7_sealed_count == 0) ? "" : "s",
                           mstr);
                    if (sealed_count > 0) {
                        for (size_t i = 0; i < sealed_count; i++) {
                            char hex[65];
                            tpm_pin_format_hex32(sealed_digests[i], hex);
                            bool is_cur = (st.pcr7_current_hex[0] != '\0' && strcasecmp(hex, st.pcr7_current_hex) == 0);
                            printf("  Sealed [%zu]:       %s%s\n", i + 1, hex, is_cur ? " (current boot)" : "");
                        }
                    }
                } else {
                    printf("Sealed Policy:      %s\n", st.is_enrolled ? "Not PCR 7 bound" : "Not enrolled");
                }
                printf("Configured Profiles (%u/%u):\n", cfg.pcr7_digest_count, TPM_PIN_MAX_PCR7_DIGESTS);
                if (cfg.pcr7_digest_count == 0) {
                    printf("  (none — uses current boot PCR 7 only during enroll/change-pin)\n");
                } else {
                    for (uint32_t i = 0; i < cfg.pcr7_digest_count; i++) {
                        char hex[65];
                        tpm_pin_format_hex32(cfg.pcr7_digests[i], hex);
                        bool is_cur = (st.pcr7_current_hex[0] != '\0' && strcasecmp(hex, st.pcr7_current_hex) == 0);
                        printf("  [%u] %s%s\n", i + 1, hex, is_cur ? " (current boot)" : "");
                    }
                }
            }
            exit_code = 0;
            goto cleanup;
        } else if (strcmp(sub, "add") == 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
                goto cleanup;
            }
            uint8_t explicit_digest[TPM_PIN_PCR7_DIGEST_LEN];
            const uint8_t *explicit_ptr = NULL;
            if (arg_digest) {
                if (!tpm_pin_parse_hex32(arg_digest, explicit_digest)) {
                    fprintf(stderr, "Error: --digest must be a 64-character hexadecimal SHA-256 PCR 7 digest.\n");
                    goto cleanup;
                }
                explicit_ptr = explicit_digest;
            }

            uint8_t new_digest[TPM_PIN_PCR7_DIGEST_LEN];
            bool already = false;
            char pcr7_err[256] = {0};
            if (!prepare_pcr7_add_to_config(uid, &cfg, explicit_ptr, new_digest, &already, pcr7_err, sizeof(pcr7_err))) {
                fprintf(stderr, "Error: %s\n", pcr7_err[0] ? pcr7_err : "Failed to add PCR 7 profile.");
                goto cleanup;
            }

            char hex[65];
            tpm_pin_format_hex32(new_digest, hex);
            if (!tpm_pin_config_save(NULL, &cfg)) {
                fprintf(stderr, "Error: Failed to save configuration.\n");
                goto cleanup;
            }
            printf("%s PCR 7 profile %s (%u/%u configured).\n",
                   already ? "PCR 7 profile already present:" : "Added",
                   hex, cfg.pcr7_digest_count, TPM_PIN_MAX_PCR7_DIGESTS);
            printf("Next step: run 'sudo tpm-pin-ctl enroll --user %s' (or 'change-pin' if current boot already matches) to re-seal the TPM blob.\n",
                   username ? username : "unknown");
            exit_code = 0;
            goto cleanup;
        } else if (strcmp(sub, "remove") == 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
                goto cleanup;
            }
            const char *target = (argc >= 4 && argv[3][0] != '-') ? argv[3] : arg_digest;
            if (!target || target[0] == '\0') {
                fprintf(stderr, "Error: Usage: %s pcr7 remove <index|hex-prefix|64-hex>\n", argv[0]);
                goto cleanup;
            }
            int remove_idx = -1;
            uint32_t idx_val = 0;
            if (parse_u32_strict(target, &idx_val) && idx_val >= 1 && idx_val <= cfg.pcr7_digest_count) {
                remove_idx = (int)(idx_val - 1);
            } else {
                size_t tlen = strlen(target);
                if (tlen < 6) {
                    fprintf(stderr, "Error: Specify a 1-based index (1-%u) or at least 6 hex characters.\n",
                            cfg.pcr7_digest_count);
                    goto cleanup;
                }
                int matches = 0;
                for (uint32_t i = 0; i < cfg.pcr7_digest_count; i++) {
                    char hex[65];
                    tpm_pin_format_hex32(cfg.pcr7_digests[i], hex);
                    if (strncasecmp(hex, target, tlen) == 0) {
                        remove_idx = (int)i;
                        matches++;
                    }
                }
                if (matches > 1) {
                    fprintf(stderr, "Error: Ambiguous hex prefix '%s' matched %d profiles.\n", target, matches);
                    goto cleanup;
                }
            }
            if (remove_idx < 0 || (uint32_t)remove_idx >= cfg.pcr7_digest_count) {
                fprintf(stderr, "Error: No matching configured PCR 7 profile found for '%s'.\n", target);
                goto cleanup;
            }
            char removed_hex[65];
            tpm_pin_format_hex32(cfg.pcr7_digests[remove_idx], removed_hex);
            for (uint32_t i = (uint32_t)remove_idx; i + 1 < cfg.pcr7_digest_count; i++) {
                memcpy(cfg.pcr7_digests[i], cfg.pcr7_digests[i + 1], TPM_PIN_PCR7_DIGEST_LEN);
            }
            cfg.pcr7_digest_count--;
            memset(cfg.pcr7_digests[cfg.pcr7_digest_count], 0, TPM_PIN_PCR7_DIGEST_LEN);
            if (!tpm_pin_config_save(NULL, &cfg)) {
                fprintf(stderr, "Error: Failed to save configuration.\n");
                goto cleanup;
            }
            printf("Removed PCR 7 profile %s (%u remaining). Re-seal your PIN ('sudo tpm-pin-ctl enroll' or 'change-pin') to update the TPM blob.\n",
                   removed_hex, cfg.pcr7_digest_count);
            exit_code = 0;
            goto cleanup;
        } else if (strcmp(sub, "clear") == 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
                goto cleanup;
            }
            cfg.pcr7_digest_count = 0;
            memset(cfg.pcr7_digests, 0, sizeof(cfg.pcr7_digests));
            if (!tpm_pin_config_save(NULL, &cfg)) {
                fprintf(stderr, "Error: Failed to save configuration.\n");
                goto cleanup;
            }
            printf("Cleared configured PCR 7 boot profiles. Re-seal your PIN to bind only to the active boot.\n");
            exit_code = 0;
            goto cleanup;
        } else {
            fprintf(stderr, "Error: Unknown pcr7 subcommand '%s'. Expected list, status, add, remove, or clear.\n", sub);
            goto cleanup;
        }
    }

    if (strcmp(action, "da-reset") == 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
            goto cleanup;
        }
        maybe_prompt_lockout_auth(uid, &cfg, &opt_lockout_auth);

        uid_t all_uids[256];
        size_t n_users = tpm_pin_list_enrolled_users(&cfg, all_uids, sizeof(all_uids) / sizeof(all_uids[0]));
        for (size_t i = 0; i < n_users; i++) {
            (void)tpm_pin_reset_user_failed_tries(all_uids[i], &cfg);
        }
        (void)tpm_pin_reset_user_failed_tries(uid, &cfg);

        ESYS_CONTEXT *ctx = NULL;
        TSS2_RC rc = tpm_engine_init(cfg.tcti_name, &ctx);
        if (rc == TSS2_RC_SUCCESS && ctx) {
            rc = tpm_engine_reset_da_lockout(ctx);
            tpm_engine_destroy(&ctx);
            if (rc == TSS2_RC_SUCCESS) {
                printf("Success: TPM Dictionary Attack lockout counter and per-user failure counters reset.\n");
                exit_code = 0;
                goto cleanup;
            }
        }
        if (tpm_pin_rc_is_bad_auth((uint32_t)rc) ||
            (((rc & 0x80U) != 0U) && ((rc & 0xBFU) == (TPM2_RC_AUTH_FAIL & 0xBFU)))) {
            fprintf(stderr, "Failed to reset TPM lockout counter (RC: 0x%x): TPM Lockout hierarchy has a password set (lockoutAuthSet). Pass --lockout-auth or set TPM_PIN_LOCKOUT_AUTH.\n", rc);
        } else {
            fprintf(stderr, "Failed to reset TPM lockout counter (RC: 0x%x). Requires root / lockout authorization.\n", rc);
        }
        goto cleanup;
    }

    if (strcmp(action, "da-config") == 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
            goto cleanup;
        }
        maybe_prompt_lockout_auth(uid, &cfg, &opt_lockout_auth);
        uint32_t max_tries = cfg.da_max_tries;
        uint32_t recovery_sec = cfg.da_recovery_time;
        uint32_t lockout_recovery = cfg.da_lockout_recovery;

        if (arg_max_tries) {
            if (!parse_u32_strict(arg_max_tries, &max_tries) || max_tries < 1 || max_tries > 1000) {
                fprintf(stderr, "Error: --max-tries must be an integer between 1 and 1000.\n");
                goto cleanup;
            }
        }
        if (arg_recovery_sec) {
            if (!parse_u32_strict(arg_recovery_sec, &recovery_sec) || recovery_sec < 1 || recovery_sec > 2592000U) {
                fprintf(stderr, "Error: --recovery-sec must be an integer between 1 and 2592000.\n");
                goto cleanup;
            }
        }
        if (arg_lockout_recovery) {
            if (!parse_u32_strict(arg_lockout_recovery, &lockout_recovery) || lockout_recovery < 1 || lockout_recovery > 2592000U) {
                fprintf(stderr, "Error: --lockout-recovery must be an integer between 1 and 2592000.\n");
                goto cleanup;
            }
        }

        ESYS_CONTEXT *ctx = NULL;
        TSS2_RC rc = tpm_engine_init(cfg.tcti_name, &ctx);
        if (rc == TSS2_RC_SUCCESS && ctx) {
            rc = tpm_engine_configure_da(ctx, max_tries, recovery_sec, lockout_recovery);
            tpm_engine_destroy(&ctx);
            if (rc == TSS2_RC_SUCCESS) {
                cfg.da_max_tries = max_tries;
                cfg.da_recovery_time = recovery_sec;
                cfg.da_lockout_recovery = lockout_recovery;
                if (!tpm_pin_config_save(NULL, &cfg)) {
                    fprintf(stderr, "Error: Hardware DA parameters updated, but failed to save config file.\n");
                    goto cleanup;
                }
                printf("Success: TPM Dictionary Attack parameters configured (max_tries=%u, recovery=%u, lockout_recovery=%u).\n",
                       max_tries, recovery_sec, lockout_recovery);
                exit_code = 0;
                goto cleanup;
            }
        }
        if (tpm_pin_rc_is_bad_auth((uint32_t)rc) ||
            (((rc & 0x80U) != 0U) && ((rc & 0xBFU) == (TPM2_RC_AUTH_FAIL & 0xBFU)))) {
            fprintf(stderr, "Failed to configure TPM DA protection (RC: 0x%x): TPM Lockout hierarchy has a password set (lockoutAuthSet). Pass --lockout-auth or set TPM_PIN_LOCKOUT_AUTH.\n", rc);
        } else {
            fprintf(stderr, "Failed to configure TPM DA protection (RC: 0x%x). Requires root / lockout authorization.\n", rc);
        }
        goto cleanup;
    }

    if (strcmp(action, "config") == 0) {
        if (argc < 3) {
            printf("Usage: %s config list [--json] | config get <key> | config set <key> <value>\n", argv[0]);
            goto cleanup;
        }
        const char *sub = argv[2];

        if (strcmp(sub, "list") == 0) {
            if (json_output) {
                printf("{\n");
                printf("  \"digits_only\": %s,\n", cfg.digits_only ? "true" : "false");
                printf("  \"min_length\": %u,\n", cfg.min_length);
                printf("  \"max_length\": %u,\n", cfg.max_length);
                printf("  \"disallow_simple_pins\": %s,\n", cfg.disallow_simple_pins ? "true" : "false");
                printf("  \"enable_login\": %s,\n", cfg.enable_login ? "true" : "false");
                printf("  \"enable_lockscreen\": %s,\n", cfg.enable_lockscreen ? "true" : "false");
                printf("  \"enable_sudo\": %s,\n", cfg.enable_sudo ? "true" : "false");
                printf("  \"enable_polkit\": %s,\n", cfg.enable_polkit ? "true" : "false");
                printf("  \"enable_keyring_unlock\": %s,\n", cfg.enable_keyring_unlock ? "true" : "false");
                printf("  \"bind_pcr7\": %s,\n", cfg.bind_pcr7 ? "true" : "false");
                char pcr7_list_buf[TPM_PIN_MAX_PCR7_DIGESTS * 66 + 4];
                tpm_pin_config_format_pcr7_digests(&cfg, pcr7_list_buf, sizeof(pcr7_list_buf));
                printf("  \"pcr7_digests\": ");
                print_json_escaped(pcr7_list_buf);
                printf(",\n");
                printf("  \"da_max_tries\": %u,\n", cfg.da_max_tries);
                printf("  \"da_recovery_time\": %u,\n", cfg.da_recovery_time);
                printf("  \"da_lockout_recovery\": %u,\n", cfg.da_lockout_recovery);
                printf("  \"tcti_name\": ");
                print_json_escaped(cfg.tcti_name);
                printf(",\n");
                printf("  \"data_dir\": ");
                print_json_escaped(cfg.data_dir);
                printf("\n");
                printf("}\n");
            } else {
                printf("digits_only = %s\n", cfg.digits_only ? "true" : "false");
                printf("min_length = %u\n", cfg.min_length);
                printf("max_length = %u\n", cfg.max_length);
                printf("disallow_simple_pins = %s\n", cfg.disallow_simple_pins ? "true" : "false");
                printf("enable_login = %s\n", cfg.enable_login ? "true" : "false");
                printf("enable_lockscreen = %s\n", cfg.enable_lockscreen ? "true" : "false");
                printf("enable_sudo = %s\n", cfg.enable_sudo ? "true" : "false");
                printf("enable_polkit = %s\n", cfg.enable_polkit ? "true" : "false");
                printf("enable_keyring_unlock = %s\n", cfg.enable_keyring_unlock ? "true" : "false");
                printf("bind_pcr7 = %s\n", cfg.bind_pcr7 ? "true" : "false");
                char pcr7_list_buf[TPM_PIN_MAX_PCR7_DIGESTS * 66 + 4];
                tpm_pin_config_format_pcr7_digests(&cfg, pcr7_list_buf, sizeof(pcr7_list_buf));
                printf("pcr7_digests = %s\n", pcr7_list_buf[0] ? pcr7_list_buf : "(none)");
                printf("da_max_tries = %u\n", cfg.da_max_tries);
                printf("da_recovery_time = %u\n", cfg.da_recovery_time);
                printf("da_lockout_recovery = %u\n", cfg.da_lockout_recovery);
                printf("tcti_name = %s\n", cfg.tcti_name[0] ? cfg.tcti_name : "(auto)");
                printf("data_dir = %s\n", cfg.data_dir);
            }
            exit_code = 0;
            goto cleanup;
        }

        if (argc < 4) {
            printf("Usage: %s config list [--json] | config get <key> | config set <key> <value>\n", argv[0]);
            goto cleanup;
        }
        const char *key = argv[3];

        if (strcmp(sub, "get") == 0) {
            if (strcasecmp(key, "digits_only") == 0) printf("%s\n", cfg.digits_only ? "true" : "false");
            else if (strcasecmp(key, "min_length") == 0) printf("%u\n", cfg.min_length);
            else if (strcasecmp(key, "max_length") == 0) printf("%u\n", cfg.max_length);
            else if (strcasecmp(key, "disallow_simple_pins") == 0) printf("%s\n", cfg.disallow_simple_pins ? "true" : "false");
            else if (strcasecmp(key, "enable_login") == 0) printf("%s\n", cfg.enable_login ? "true" : "false");
            else if (strcasecmp(key, "enable_lockscreen") == 0) printf("%s\n", cfg.enable_lockscreen ? "true" : "false");
            else if (strcasecmp(key, "enable_sudo") == 0) printf("%s\n", cfg.enable_sudo ? "true" : "false");
            else if (strcasecmp(key, "enable_polkit") == 0) printf("%s\n", cfg.enable_polkit ? "true" : "false");
            else if (strcasecmp(key, "enable_keyring_unlock") == 0) printf("%s\n", cfg.enable_keyring_unlock ? "true" : "false");
            else if (strcasecmp(key, "bind_pcr7") == 0) printf("%s\n", cfg.bind_pcr7 ? "true" : "false");
            else if (strcasecmp(key, "pcr7_digests") == 0) {
                char pcr7_list_buf[TPM_PIN_MAX_PCR7_DIGESTS * 66 + 4];
                tpm_pin_config_format_pcr7_digests(&cfg, pcr7_list_buf, sizeof(pcr7_list_buf));
                printf("%s\n", pcr7_list_buf);
            }
            else if (strcasecmp(key, "da_max_tries") == 0) printf("%u\n", cfg.da_max_tries);
            else if (strcasecmp(key, "da_recovery_time") == 0) printf("%u\n", cfg.da_recovery_time);
            else if (strcasecmp(key, "da_lockout_recovery") == 0) printf("%u\n", cfg.da_lockout_recovery);
            else if (strcasecmp(key, "tcti_name") == 0) printf("%s\n", cfg.tcti_name);
            else if (strcasecmp(key, "data_dir") == 0) printf("%s\n", cfg.data_dir);
            else {
                fprintf(stderr, "Error: Unknown config key '%s'\n", key);
                goto cleanup;
            }
            exit_code = 0;
            goto cleanup;
        } else if (strcmp(sub, "set") == 0 && argc >= 5) {
            if (geteuid() != 0) {
                fprintf(stderr, "Error: Root privileges required. Run with sudo or pkexec.\n");
                goto cleanup;
            }
            const char *val = argv[4];
            bool bval = false;
            uint32_t uval = 0;
            bool da_changed = false;

            if (strcasecmp(key, "digits_only") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: digits_only requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.digits_only = bval;
            } else if (strcasecmp(key, "min_length") == 0) {
                if (!parse_u32_strict(val, &uval) || uval < 4 || uval > TPM_PIN_MAX_PIN_LEN) {
                    fprintf(stderr, "Error: min_length must be between 4 and %d\n", TPM_PIN_MAX_PIN_LEN);
                    goto cleanup;
                }
                cfg.min_length = uval;
                if (cfg.max_length < cfg.min_length) cfg.max_length = cfg.min_length;
            } else if (strcasecmp(key, "max_length") == 0) {
                if (!parse_u32_strict(val, &uval) || uval < 4 || uval > TPM_PIN_MAX_PIN_LEN) {
                    fprintf(stderr, "Error: max_length must be between 4 and %d\n", TPM_PIN_MAX_PIN_LEN);
                    goto cleanup;
                }
                cfg.max_length = uval;
                if (cfg.min_length > cfg.max_length) cfg.min_length = cfg.max_length;
            } else if (strcasecmp(key, "disallow_simple_pins") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: disallow_simple_pins requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.disallow_simple_pins = bval;
            } else if (strcasecmp(key, "enable_login") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: enable_login requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.enable_login = bval;
            } else if (strcasecmp(key, "enable_lockscreen") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: enable_lockscreen requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.enable_lockscreen = bval;
            } else if (strcasecmp(key, "enable_sudo") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: enable_sudo requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.enable_sudo = bval;
            } else if (strcasecmp(key, "enable_polkit") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: enable_polkit requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.enable_polkit = bval;
            } else if (strcasecmp(key, "enable_keyring_unlock") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: enable_keyring_unlock requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.enable_keyring_unlock = bval;
            } else if (strcasecmp(key, "bind_pcr7") == 0) {
                if (!parse_bool_strict(val, &bval)) {
                    fprintf(stderr, "Error: bind_pcr7 requires a boolean value (true/false).\n");
                    goto cleanup;
                }
                cfg.bind_pcr7 = bval;
            } else if (strcasecmp(key, "pcr7_digests") == 0) {
                uint8_t parsed_digests[TPM_PIN_MAX_PCR7_DIGESTS][TPM_PIN_PCR7_DIGEST_LEN];
                uint32_t parsed_count = 0;
                if (!tpm_pin_config_parse_pcr7_digests(val, parsed_digests, &parsed_count)) {
                    fprintf(stderr, "Error: pcr7_digests must be empty or a comma-separated list of up to %u 64-hex SHA-256 digests.\n",
                            TPM_PIN_MAX_PCR7_DIGESTS);
                    goto cleanup;
                }
                memset(cfg.pcr7_digests, 0, sizeof(cfg.pcr7_digests));
                if (parsed_count > 0) {
                    memcpy(cfg.pcr7_digests, parsed_digests, parsed_count * TPM_PIN_PCR7_DIGEST_LEN);
                }
                cfg.pcr7_digest_count = parsed_count;
            } else if (strcasecmp(key, "da_max_tries") == 0) {
                if (!parse_u32_strict(val, &uval) || uval < 1 || uval > 1000) {
                    fprintf(stderr, "Error: da_max_tries must be between 1 and 1000\n");
                    goto cleanup;
                }
                cfg.da_max_tries = uval;
                da_changed = true;
            } else if (strcasecmp(key, "da_recovery_time") == 0) {
                if (!parse_u32_strict(val, &uval) || uval < 1 || uval > 2592000U) {
                    fprintf(stderr, "Error: da_recovery_time must be between 1 and 2592000\n");
                    goto cleanup;
                }
                cfg.da_recovery_time = uval;
                da_changed = true;
            } else if (strcasecmp(key, "da_lockout_recovery") == 0) {
                if (!parse_u32_strict(val, &uval) || uval < 1 || uval > 2592000U) {
                    fprintf(stderr, "Error: da_lockout_recovery must be between 1 and 2592000\n");
                    goto cleanup;
                }
                cfg.da_lockout_recovery = uval;
                da_changed = true;
            } else {
                fprintf(stderr, "Error: Unknown config key '%s'\n", key);
                goto cleanup;
            }

            if (tpm_pin_config_save(NULL, &cfg)) {
                if (strcasecmp(key, "enable_keyring_unlock") == 0 && pam_manager_is_enabled()) {
                    linux_distro_t d = pam_manager_detect_distro();
                    if (d == DISTRO_ARCH) {
                        pam_manager_configure_arch_keyring_file("/etc/pam.d/system-local-login", cfg.enable_keyring_unlock);
                    }
                }
                if (da_changed) {
                    ESYS_CONTEXT *ctx = NULL;
                    if (tpm_engine_init(cfg.tcti_name, &ctx) == TSS2_RC_SUCCESS && ctx) {
                        (void)tpm_engine_configure_da(ctx, cfg.da_max_tries, cfg.da_recovery_time, cfg.da_lockout_recovery);
                        tpm_engine_destroy(&ctx);
                    }
                }
                printf("Updated config: %s = %s\n", key, val);
                exit_code = 0;
                goto cleanup;
            } else {
                fprintf(stderr, "Failed to save configuration. Run with sudo/pkexec.\n");
                goto cleanup;
            }
        }
    }

    print_usage(argv[0]);

cleanup:
    unsetenv("TPM_PIN_OWNER_AUTH");
    unsetenv("TPM_PIN_LOCKOUT_AUTH");
    if (opt_pin_buf) {
        tpm_pin_zero(opt_pin_buf, strlen(opt_pin_buf));
        free(opt_pin_buf);
    }
    if (opt_pwd_buf) {
        tpm_pin_zero(opt_pwd_buf, strlen(opt_pwd_buf));
        free(opt_pwd_buf);
    }
    if (opt_owner_auth) {
        tpm_pin_zero(opt_owner_auth, strlen(opt_owner_auth));
        free(opt_owner_auth);
    }
    if (opt_lockout_auth) {
        tpm_pin_zero(opt_lockout_auth, strlen(opt_lockout_auth));
        free(opt_lockout_auth);
    }
    return exit_code;
}
