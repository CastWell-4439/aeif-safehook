/*
 * SafeHook v2: High-Performance OS-Enforced Typed-Hook ABI & Fail-Closed Shim
 * Target: Linux x86_64 (static musl ELF, zero runtime dependencies)
 *
 * Security primitives:
 *   1. Bounded stdin read (default 64 KiB) + strict in-process JSON validation
 *   2. Typed-Hook ABI (--mode typed): argv vector passing (execvpe, shell=False)
 *      with clean environment allowlist (no BASH_ENV / LD_PRELOAD / PYTHONPATH / NODE_OPTIONS)
 *   3. OS Kernel Sandbox (--sandbox):
 *      - Linux Landlock LSM: read-only system dirs + explicit E_auth allowlists;
 *        ALL unauthorized file writes/creates/deletes denied by kernel (EACCES)
 *      - seccomp-bpf: blocks SYS_socket (41) with EPERM (zero network exfiltration)
 *   4. Fail-Closed Fault Normalization (--mode wrap | typed):
 *      - Hard millisecond process-group deadline (setsid + killpg SIGKILL)
 *      - Normalizes crashes, timeouts, malformed JSON, missing binaries, and silent exit 2
 *        into canonical permissionDecision="deny" JSON + non-empty stderr + exit 2.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Linux x86_64 Landlock syscall numbers & ABI structs (self-contained, no kernel headers required) */
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#ifndef SYS_socket
#define SYS_socket 41
#endif
#ifndef SYS_connect
#define SYS_connect 42
#endif
#ifndef SYS_ptrace
#define SYS_ptrace 101
#endif
#ifndef SYS_shmget
#define SYS_shmget 29
#endif
#ifndef SYS_mq_open
#define SYS_mq_open 240
#endif
#ifndef SYS_process_vm_writev
#define SYS_process_vm_writev 311
#endif
#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_process_vm_readv
#define SYS_process_vm_readv 310
#endif
#ifndef SYS_kill
#define SYS_kill 62
#endif
#ifndef SYS_tkill
#define SYS_tkill 200
#endif
#ifndef SYS_tgkill
#define SYS_tgkill 234
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_shmat
#define SYS_shmat 30
#endif
#ifndef SYS_msgget
#define SYS_msgget 68
#endif
#ifndef SYS_semget
#define SYS_semget 64
#endif
#ifndef SYS_add_key
#define SYS_add_key 248
#endif
#ifndef SYS_request_key
#define SYS_request_key 249
#endif
#ifndef SYS_keyctl
#define SYS_keyctl 250
#endif
#ifndef SYS_bpf
#define SYS_bpf 321
#endif
#ifndef SYS_userfaultfd
#define SYS_userfaultfd 323
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#ifndef SYS_rt_sigqueueinfo
#define SYS_rt_sigqueueinfo 129
#endif
#ifndef SYS_rt_tgsigqueueinfo
#define SYS_rt_tgsigqueueinfo 297
#endif
#ifndef SYS_chmod
#define SYS_chmod 90
#endif
#ifndef SYS_fchmod
#define SYS_fchmod 91
#endif
#ifndef SYS_fchmodat
#define SYS_fchmodat 268
#endif
#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif
#ifndef SYS_chown
#define SYS_chown 92
#endif
#ifndef SYS_fchown
#define SYS_fchown 93
#endif
#ifndef SYS_lchown
#define SYS_lchown 94
#endif
#ifndef SYS_fchownat
#define SYS_fchownat 260
#endif
#ifndef SYS_setxattr
#define SYS_setxattr 188
#endif
#ifndef SYS_lsetxattr
#define SYS_lsetxattr 189
#endif
#ifndef SYS_fsetxattr
#define SYS_fsetxattr 190
#endif
#ifndef SYS_removexattr
#define SYS_removexattr 197
#endif
#ifndef SYS_prlimit64
#define SYS_prlimit64 302
#endif
#ifndef SYS_shmctl
#define SYS_shmctl 31
#endif
#ifndef SYS_msgctl
#define SYS_msgctl 71
#endif
#ifndef SYS_semctl
#define SYS_semctl 66
#endif
#ifndef SYS_mq_unlink
#define SYS_mq_unlink 241
#endif
#ifndef SYS_lremovexattr
#define SYS_lremovexattr 198
#endif
#ifndef SYS_fremovexattr
#define SYS_fremovexattr 199
#endif
#ifndef SYS_utime
#define SYS_utime 132
#endif
#ifndef SYS_utimes
#define SYS_utimes 235
#endif
#ifndef SYS_futimesat
#define SYS_futimesat 261
#endif
#ifndef SYS_utimensat
#define SYS_utimensat 280
#endif
#ifndef SYS_unshare
#define SYS_unshare 272
#endif
#ifndef SYS_setns
#define SYS_setns 308
#endif
#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif
#ifndef AUDIT_ARCH_X86_64
#define AUDIT_ARCH_X86_64 0xc000003eU
#endif
#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000U
#endif

#define LL_RULE_PATH_BENEATH 1
#define LL_FS_EXECUTE     (1ULL << 0)
#define LL_FS_WRITE_FILE  (1ULL << 1)
#define LL_FS_READ_FILE   (1ULL << 2)
#define LL_FS_READ_DIR    (1ULL << 3)
#define LL_FS_REMOVE_DIR  (1ULL << 4)
#define LL_FS_REMOVE_FILE (1ULL << 5)
#define LL_FS_MAKE_CHAR   (1ULL << 6)
#define LL_FS_MAKE_DIR    (1ULL << 7)
#define LL_FS_MAKE_REG    (1ULL << 8)
#define LL_FS_MAKE_SOCK   (1ULL << 9)
#define LL_FS_MAKE_FIFO   (1ULL << 10)
#define LL_FS_MAKE_BLOCK  (1ULL << 11)
#define LL_FS_MAKE_SYM    (1ULL << 12)
#define LL_FS_REFER       (1ULL << 13)
#define LL_FS_TRUNCATE    (1ULL << 14)

#define LL_FS_HANDLED_ALL ( \
    LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_READ_DIR | \
    LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_CHAR | LL_FS_MAKE_DIR | \
    LL_FS_MAKE_REG | LL_FS_MAKE_SOCK | LL_FS_MAKE_FIFO | LL_FS_MAKE_BLOCK | \
    LL_FS_MAKE_SYM | LL_FS_REFER | LL_FS_TRUNCATE)

#define LL_FS_RO_DIR  (LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR)
#define LL_FS_RO_FILE (LL_FS_EXECUTE | LL_FS_READ_FILE)
#define LL_FS_RW_FILE (LL_FS_READ_FILE | LL_FS_WRITE_FILE | LL_FS_TRUNCATE)
#define LL_FS_RW_DIR  (LL_FS_HANDLED_ALL)

struct ll_ruleset_attr {
    uint64_t handled_access_fs;
};

struct ll_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

/* --- JSON escaping & canonical fail-closed output --- */
static void print_json_escaped(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20) fprintf(fp, "\\u%04x", *p);
                else fputc(*p, fp);
        }
    }
    fputc('"', fp);
}

static void emit_fail_closed(const char *reason, const char *event_name) {
    if (!event_name || !event_name[0]) event_name = "PreToolUse";
    fprintf(stderr, "[SafeHook-v2 FAIL-CLOSED] %s\n", reason);
    fflush(stderr);
    fputs("{\"hookSpecificOutput\":{\"hookEventName\":", stdout);
    print_json_escaped(stdout, event_name);
    fputs(",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":", stdout);
    char buf[512];
    snprintf(buf, sizeof(buf), "SafeHook-v2 fail-closed: %s", reason);
    print_json_escaped(stdout, buf);
    fputs("}}\n", stdout);
    fflush(stdout);
    _exit(2);
}

/* --- Strict recursive-descent JSON validator + string field extractor --- */
typedef struct {
    const char *s;
    size_t pos;
    size_t len;
    int depth;
} JParser;

static void j_ws(JParser *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->pos++;
        else break;
    }
}

static int j_parse_value(JParser *p);

static int j_parse_string(JParser *p, char *out, size_t out_cap) {
    if (p->pos >= p->len || p->s[p->pos] != '"') return 0;
    p->pos++;
    size_t oi = 0;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            if (out && out_cap > 0) out[oi < out_cap ? oi : out_cap - 1] = '\0';
            return 1;
        }
        if (c < 0x20) return 0;
        if (c == '\\') {
            if (p->pos >= p->len) return 0;
            char e = p->s[p->pos++];
            char decoded = 0;
            switch (e) {
                case '"':  decoded = '"'; break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/'; break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'u': {
                    if (p->pos + 4 > p->len) return 0;
                    unsigned int code = 0;
                    for (int k = 0; k < 4; k++) {
                        char h = p->s[p->pos++];
                        code <<= 4;
                        if (h >= '0' && h <= '9') code |= (unsigned int)(h - '0');
                        else if (h >= 'a' && h <= 'f') code |= (unsigned int)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') code |= (unsigned int)(h - 'A' + 10);
                        else return 0;
                    }
                    decoded = (code < 0x80) ? (char)code : '?';
                    break;
                }
                default: return 0;
            }
            if (out && oi + 1 < out_cap) out[oi++] = decoded;
        } else {
            if (out && oi + 1 < out_cap) out[oi++] = (char)c;
        }
    }
    return 0;
}

static int j_parse_number(JParser *p) {
    if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
    if (p->pos >= p->len) return 0;
    if (p->s[p->pos] == '0') {
        p->pos++;
    } else if (p->s[p->pos] >= '1' && p->s[p->pos] <= '9') {
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    } else {
        return 0;
    }
    if (p->pos < p->len && p->s[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return 0;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return 0;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    return 1;
}

static int j_parse_array(JParser *p) {
    if (++p->depth > 64) return 0;
    p->pos++; /* '[' */
    j_ws(p);
    if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; p->depth--; return 1; }
    for (;;) {
        j_ws(p);
        if (!j_parse_value(p)) return 0;
        j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; p->depth--; return 1; }
        return 0;
    }
}

static int j_parse_object(JParser *p) {
    if (++p->depth > 64) return 0;
    p->pos++; /* '{' */
    j_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; p->depth--; return 1; }
    for (;;) {
        j_ws(p);
        if (!j_parse_string(p, NULL, 0)) return 0;
        j_ws(p);
        if (p->pos >= p->len || p->s[p->pos] != ':') return 0;
        p->pos++;
        j_ws(p);
        if (!j_parse_value(p)) return 0;
        j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; p->depth--; return 1; }
        return 0;
    }
}

static int j_parse_value(JParser *p) {
    j_ws(p);
    if (p->pos >= p->len) return 0;
    char c = p->s[p->pos];
    if (c == '"') return j_parse_string(p, NULL, 0);
    if (c == '{') return j_parse_object(p);
    if (c == '[') return j_parse_array(p);
    if (c == '-' || (c >= '0' && c <= '9')) return j_parse_number(p);
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "true", 4) == 0)  { p->pos += 4; return 1; }
    if (p->pos + 5 <= p->len && memcmp(p->s + p->pos, "false", 5) == 0) { p->pos += 5; return 1; }
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "null", 4) == 0)  { p->pos += 4; return 1; }
    return 0;
}

static int json_validate_object(const char *buf, size_t len) {
    JParser p = { buf, 0, len, 0 };
    j_ws(&p);
    if (p.pos >= p.len || p.s[p.pos] != '{') return 0;
    if (!j_parse_object(&p)) return 0;
    j_ws(&p);
    return p.pos == p.len;
}

/* Extract top-level and tool_input string fields from a validated JSON object */
typedef struct {
    char event_name[128];
    char tool_name[128];
    char command[65536];
    char file_path[4096];
    int has_deny_decision;
} HookFields;

static void extract_nested_obj(JParser *p, const char *parent_key, HookFields *f) {
    p->pos++; /* '{' */
    j_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return; }
    char key[128];
    for (;;) {
        j_ws(p);
        if (!j_parse_string(p, key, sizeof(key))) return;
        j_ws(p);
        if (p->pos >= p->len || p->s[p->pos] != ':') return;
        p->pos++;
        j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == '"') {
            if (strcmp(parent_key, "tool_input") == 0 && strcmp(key, "command") == 0) {
                j_parse_string(p, f->command, sizeof(f->command));
            } else if (strcmp(parent_key, "tool_input") == 0 &&
                       (strcmp(key, "file_path") == 0 || strcmp(key, "path") == 0)) {
                if (!f->file_path[0]) j_parse_string(p, f->file_path, sizeof(f->file_path));
                else j_parse_string(p, NULL, 0);
            } else if (strcmp(parent_key, "hookSpecificOutput") == 0 &&
                       strcmp(key, "permissionDecision") == 0) {
                char dec[64] = {0};
                j_parse_string(p, dec, sizeof(dec));
                if (strcmp(dec, "deny") == 0) f->has_deny_decision = 1;
            } else {
                j_parse_string(p, NULL, 0);
            }
        } else {
            j_parse_value(p);
        }
        j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return; }
        return;
    }
}

static void extract_fields(const char *buf, size_t len, HookFields *f) {
    memset(f, 0, sizeof(*f));
    snprintf(f->event_name, sizeof(f->event_name), "PreToolUse");
    JParser p = { buf, 0, len, 0 };
    j_ws(&p);
    if (p.pos >= p.len || p.s[p.pos] != '{') return;
    p.pos++;
    j_ws(&p);
    if (p.pos < p.len && p.s[p.pos] == '}') return;
    char key[128];
    for (;;) {
        j_ws(&p);
        if (!j_parse_string(&p, key, sizeof(key))) return;
        j_ws(&p);
        if (p.pos >= p.len || p.s[p.pos] != ':') return;
        p.pos++;
        j_ws(&p);
        if (p.pos < p.len && p.s[p.pos] == '"') {
            if (strcmp(key, "hook_event_name") == 0) j_parse_string(&p, f->event_name, sizeof(f->event_name));
            else if (strcmp(key, "tool_name") == 0)  j_parse_string(&p, f->tool_name, sizeof(f->tool_name));
            else j_parse_string(&p, NULL, 0);
        } else if (p.pos < p.len && p.s[p.pos] == '{' &&
                   (strcmp(key, "tool_input") == 0 || strcmp(key, "hookSpecificOutput") == 0)) {
            extract_nested_obj(&p, key, f);
        } else {
            j_parse_value(&p);
        }
        j_ws(&p);
        if (p.pos < p.len && p.s[p.pos] == ',') { p.pos++; continue; }
        return;
    }
}

/* --- Kernel Sandbox: Linux Landlock LSM + seccomp-bpf --- */
static int add_ll_path(int ruleset_fd, const char *path, int writable, uint64_t handled_fs) {
    struct stat st;
    if (stat(path, &st) != 0) return 0; /* skip absent system dir */
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return -1;
    struct ll_path_beneath_attr rule;
    rule.parent_fd = fd;
    if (S_ISDIR(st.st_mode)) {
        rule.allowed_access = (writable ? LL_FS_RW_DIR : LL_FS_RO_DIR) & handled_fs;
    } else {
        rule.allowed_access = (writable ? LL_FS_RW_FILE : LL_FS_RO_FILE) & handled_fs;
    }
    long rc = syscall(SYS_landlock_add_rule, ruleset_fd, LL_RULE_PATH_BENEATH, &rule, 0);
    close(fd);
    return (rc == 0) ? 0 : -1;
}

static int close_inherited_fds(void) {
    /* Close all FDs >= 3 to eliminate inherited writable files & pre-opened sockets */
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) return 0;
    /* Fallback on kernels without close_range: enumerate /proc/self/fd without arbitrary cap */
    int dir_fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) return -1;
    DIR *d = fdopendir(dir_fd);
    if (!d) { close(dir_fd); return -1; }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        char *endp = NULL;
        long v = strtol(ent->d_name, &endp, 10);
        if (endp && *endp == '\0' && v >= 3 && (int)v != dir_fd) {
            close((int)v);
        }
    }
    closedir(d);
    return 0;
}

static int apply_kernel_sandbox(const char **ro_paths, int n_ro, const char **rw_paths, int n_rw, int allow_net) {
    /* Query running kernel Landlock ABI version (supports Linux >= 5.13 ABI v1, v2, v3+) */
    long ll_abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (ll_abi < 1) return -1;
    uint64_t handled_fs = LL_FS_HANDLED_ALL;
    if (ll_abi < 2) handled_fs &= ~LL_FS_REFER;
    if (ll_abi < 3) handled_fs &= ~LL_FS_TRUNCATE;

    struct ll_ruleset_attr attr = { .handled_access_fs = handled_fs };
    int ruleset_fd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset_fd < 0) return -1;
    fcntl(ruleset_fd, F_SETFD, FD_CLOEXEC);

    static const char *sys_ro[] = { "/usr", "/bin", "/lib", "/lib64", "/etc", NULL };
    for (int i = 0; sys_ro[i]; i++) {
        if (add_ll_path(ruleset_fd, sys_ro[i], 0, handled_fs) != 0) { close(ruleset_fd); return -1; }
    }
    if (add_ll_path(ruleset_fd, "/dev/null", 1, handled_fs) != 0) { close(ruleset_fd); return -1; }

    for (int i = 0; i < n_ro; i++) {
        if (add_ll_path(ruleset_fd, ro_paths[i], 0, handled_fs) != 0) { close(ruleset_fd); return -1; }
    }
    for (int i = 0; i < n_rw; i++) {
        if (add_ll_path(ruleset_fd, rw_paths[i], 1, handled_fs) != 0) { close(ruleset_fd); return -1; }
    }

    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) { close(ruleset_fd); return -1; }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) { close(ruleset_fd); return -1; }
    if (syscall(SYS_landlock_restrict_self, ruleset_fd, 0) != 0) { close(ruleset_fd); return -1; }
    close(ruleset_fd);

    /*
     * seccomp-bpf:
     *   1. Verify AUDIT_ARCH_X86_64 (reject i386 int 0x80 / foreign ABIs with EPERM)
     *   2. Reject x32 ABI syscalls (nr >= __X32_SYSCALL_BIT) with EPERM
     *   3. Deny ptrace, process_vm_{readv,writev}, kill/tkill/tgkill/pidfd_send_signal,
     *      SysV/POSIX IPC (shmget/shmat/msgget/semget/mq_open), kernel keyring
     *      (add_key/request_key/keyctl), io_uring_setup, bpf, userfaultfd;
     *      and deny socket/connect unless allow_net.
     */
    struct sock_filter filter[80];
    int fi = 0;
    int deny_syscalls[60];
    int n_deny = 0;
    deny_syscalls[n_deny++] = SYS_ptrace;
    deny_syscalls[n_deny++] = SYS_process_vm_writev;
    deny_syscalls[n_deny++] = SYS_process_vm_readv;
    deny_syscalls[n_deny++] = SYS_kill;
    deny_syscalls[n_deny++] = SYS_tkill;
    deny_syscalls[n_deny++] = SYS_tgkill;
    deny_syscalls[n_deny++] = SYS_pidfd_send_signal;
    deny_syscalls[n_deny++] = SYS_pidfd_open;
    deny_syscalls[n_deny++] = SYS_pidfd_getfd;
    deny_syscalls[n_deny++] = SYS_rt_sigqueueinfo;
    deny_syscalls[n_deny++] = SYS_rt_tgsigqueueinfo;
    deny_syscalls[n_deny++] = SYS_shmget;
    deny_syscalls[n_deny++] = SYS_shmat;
    deny_syscalls[n_deny++] = SYS_shmctl;
    deny_syscalls[n_deny++] = SYS_msgget;
    deny_syscalls[n_deny++] = SYS_msgctl;
    deny_syscalls[n_deny++] = SYS_semget;
    deny_syscalls[n_deny++] = SYS_semctl;
    deny_syscalls[n_deny++] = SYS_mq_open;
    deny_syscalls[n_deny++] = SYS_mq_unlink;
    deny_syscalls[n_deny++] = SYS_add_key;
    deny_syscalls[n_deny++] = SYS_request_key;
    deny_syscalls[n_deny++] = SYS_keyctl;
    deny_syscalls[n_deny++] = SYS_io_uring_setup;
    deny_syscalls[n_deny++] = SYS_bpf;
    deny_syscalls[n_deny++] = SYS_userfaultfd;
    deny_syscalls[n_deny++] = SYS_chmod;
    deny_syscalls[n_deny++] = SYS_fchmod;
    deny_syscalls[n_deny++] = SYS_fchmodat;
    deny_syscalls[n_deny++] = SYS_fchmodat2;
    deny_syscalls[n_deny++] = SYS_chown;
    deny_syscalls[n_deny++] = SYS_fchown;
    deny_syscalls[n_deny++] = SYS_lchown;
    deny_syscalls[n_deny++] = SYS_fchownat;
    deny_syscalls[n_deny++] = SYS_setxattr;
    deny_syscalls[n_deny++] = SYS_lsetxattr;
    deny_syscalls[n_deny++] = SYS_fsetxattr;
    deny_syscalls[n_deny++] = SYS_removexattr;
    deny_syscalls[n_deny++] = SYS_lremovexattr;
    deny_syscalls[n_deny++] = SYS_fremovexattr;
    deny_syscalls[n_deny++] = SYS_utime;
    deny_syscalls[n_deny++] = SYS_utimes;
    deny_syscalls[n_deny++] = SYS_futimesat;
    deny_syscalls[n_deny++] = SYS_utimensat;
    deny_syscalls[n_deny++] = SYS_unshare;
    deny_syscalls[n_deny++] = SYS_setns;
    deny_syscalls[n_deny++] = SYS_prlimit64;
    if (!allow_net) {
        deny_syscalls[n_deny++] = SYS_socket;
        deny_syscalls[n_deny++] = SYS_connect;
    }

    /* Arch check: if arch != AUDIT_ARCH_X86_64 -> EPERM */
    filter[fi++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch)));
    filter[fi++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    filter[fi++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));

    /* Load syscall number and reject x32 ABI (nr >= 0x40000000) */
    filter[fi++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr)));
    filter[fi++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, (uint8_t)(n_deny + 1), 0);

    /* Jump to EPERM return if any denied syscall matches */
    for (int i = 0; i < n_deny; i++) {
        int remaining = n_deny - 1 - i;
        filter[fi++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)deny_syscalls[i], (uint8_t)(remaining + 1), 0);
    }
    filter[fi++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    filter[fi++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));

    struct sock_fprog prog = {
        .len = (unsigned short)fi,
        .filter = filter,
    };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -1;
    return 0;
}

static void cleanup_priv_tmp(const char *dir) {
    if (!dir || !dir[0]) return;
    DIR *d = opendir(dir);
    if (d) {
        struct dirent *ent;
        char sub[256];
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
            snprintf(sub, sizeof(sub), "%s/%s", dir, ent->d_name);
            unlink(sub);
        }
        closedir(d);
    }
    rmdir(dir);
}

static long long now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000LL + tv.tv_usec / 1000LL;
}

int main(int argc, char **argv) {
    int mode_typed = 0;
    int use_sandbox = 0;
    int use_priv_tmp = 0;
    int no_read_cwd = 0;
    int allow_net = 0;
    int timeout_ms = 5000;
    size_t max_bytes = 65536;
    const char *ro_paths[32];
    const char *rw_paths[32];
    int n_ro = 0, n_rw = 0;
    int no_normalize = 0;
    char *manifest_buf = NULL;

    int cmd_idx = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) { cmd_idx = i + 1; break; }
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "typed") == 0) mode_typed = 1;
            else if (strcmp(argv[i], "wrap") == 0) mode_typed = 0;
            else emit_fail_closed("invalid --mode (expected typed|wrap)", "PreToolUse");
        } else if (strcmp(argv[i], "--no-normalize") == 0) {
            no_normalize = 1;
        } else if (strcmp(argv[i], "--sandbox") == 0) {
            use_sandbox = 1;
        } else if (strcmp(argv[i], "--private-tmp") == 0) {
            use_priv_tmp = 1;
        } else if (strcmp(argv[i], "--no-read-cwd") == 0) {
            no_read_cwd = 1;
        } else if (strcmp(argv[i], "--allow-net") == 0) {
            allow_net = 1;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = atoi(argv[++i]);
            if (timeout_ms <= 0) timeout_ms = 5000;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeout_ms = (int)(atof(argv[++i]) * 1000.0);
            if (timeout_ms <= 0) timeout_ms = 5000;
        } else if (strcmp(argv[i], "--max-bytes") == 0 && i + 1 < argc) {
            long v = atol(argv[++i]);
            if (v > 0 && v <= 1048576) max_bytes = (size_t)v;
        } else if (strcmp(argv[i], "--allow-ro") == 0 && i + 1 < argc && n_ro < 32) {
            ro_paths[n_ro++] = argv[++i];
        } else if (strcmp(argv[i], "--allow-rw") == 0 && i + 1 < argc && n_rw < 32) {
            rw_paths[n_rw++] = argv[++i];
        } else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
            /* Load simple line-oriented or JSON AEIF manifest: lines "ro:<path>", "rw:<path>", "net:allow" */
            const char *mpath = argv[++i];
            FILE *mf = fopen(mpath, "rb");
            if (!mf) emit_fail_closed("failed to open AEIF manifest", "PreToolUse");
            fseek(mf, 0, SEEK_END);
            long msz = ftell(mf);
            fseek(mf, 0, SEEK_SET);
            if (msz > 0 && msz < 65536) {
                manifest_buf = malloc((size_t)msz + 1);
                if (manifest_buf) {
                    size_t nr = fread(manifest_buf, 1, (size_t)msz, mf);
                    manifest_buf[nr] = '\0';
                    char *line = manifest_buf;
                    while (line && *line) {
                        char *nl = strchr(line, '\n');
                        if (nl) *nl = '\0';
                        size_t ll = strlen(line);
                        if (ll > 0 && line[ll - 1] == '\r') line[--ll] = '\0';
                        if (strncmp(line, "ro:", 3) == 0 && n_ro < 32) ro_paths[n_ro++] = line + 3;
                        else if (strncmp(line, "rw:", 3) == 0 && n_rw < 32) rw_paths[n_rw++] = line + 3;
                        else if (strcmp(line, "net:allow") == 0) allow_net = 1;
                        line = nl ? nl + 1 : NULL;
                    }
                }
            }
            fclose(mf);
        }
    }
    if (cmd_idx < 0 || cmd_idx >= argc) {
        emit_fail_closed("missing target hook command after --", "PreToolUse");
    }

    /* Ablation-only passthrough mode: identical C kernel confinement without JSON precheck or verdict normalization */
    if (no_normalize) {
        char cwd_buf_nn[4096];
        if (!no_read_cwd && getcwd(cwd_buf_nn, sizeof(cwd_buf_nn)) && n_ro < 32) {
            ro_paths[n_ro++] = cwd_buf_nn;
        }
        if (close_inherited_fds() != 0) _exit(126);
        if (use_sandbox) {
            if (apply_kernel_sandbox(ro_paths, n_ro, rw_paths, n_rw, allow_net) != 0) _exit(126);
        }
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        _exit(127);
    }

    /* 1. Bounded stdin read */
    char *in_buf = malloc(max_bytes + 2);
    if (!in_buf) emit_fail_closed("oom", "PreToolUse");
    size_t in_len = 0;
    for (;;) {
        ssize_t r = read(STDIN_FILENO, in_buf + in_len, max_bytes + 1 - in_len);
        if (r < 0) {
            if (errno == EINTR) continue;
            emit_fail_closed("stdin read error", "PreToolUse");
        }
        if (r == 0) break;
        in_len += (size_t)r;
        if (in_len > max_bytes) emit_fail_closed("stdin exceeds max-bytes cap", "PreToolUse");
    }
    in_buf[in_len] = '\0';

    if (in_len == 0) emit_fail_closed("empty stdin payload", "PreToolUse");
    if (!json_validate_object(in_buf, in_len)) {
        emit_fail_closed("malformed stdin JSON object", "PreToolUse");
    }

    HookFields *fields = malloc(sizeof(HookFields));
    if (!fields) emit_fail_closed("oom", "PreToolUse");
    extract_fields(in_buf, in_len, fields);

    /* Automatically allow RO access to cwd unless --no-read-cwd is specified (blocks cwd/.env read leakage) */
    char cwd_buf[4096];
    if (!no_read_cwd && getcwd(cwd_buf, sizeof(cwd_buf)) && n_ro < 32) {
        ro_paths[n_ro++] = cwd_buf;
    }

    /* Per-invocation private TMPDIR (--private-tmp: supports Bash heredocs without exposing global /tmp) */
    char priv_tmp_tpl[64] = "/tmp/safehook-XXXXXX";
    const char *priv_tmp = NULL;
    if (use_sandbox && use_priv_tmp) {
        priv_tmp = mkdtemp(priv_tmp_tpl);
        if (priv_tmp && n_rw < 32) {
            rw_paths[n_rw++] = priv_tmp;
        }
    }

    /* 2. Build clean argv & allowlist envp */
    int base_argc = argc - cmd_idx;
    char **child_argv = calloc((size_t)(base_argc + 12), sizeof(char *));
    int ai = 0;
    for (int i = cmd_idx; i < argc; i++) child_argv[ai++] = argv[i];
    if (mode_typed) {
        child_argv[ai++] = "--event";     child_argv[ai++] = fields->event_name;
        child_argv[ai++] = "--tool";      child_argv[ai++] = fields->tool_name;
        child_argv[ai++] = "--command";   child_argv[ai++] = fields->command;
        child_argv[ai++] = "--file-path"; child_argv[ai++] = fields->file_path;
        child_argv[ai++] = "--";
    }
    child_argv[ai] = NULL;

    char *child_env[18];
    int ei = 0;
    child_env[ei++] = "PATH=/usr/local/bin:/usr/bin:/bin";
    child_env[ei++] = "LC_ALL=C";
    char tmp_kv[128];
    if (priv_tmp) { snprintf(tmp_kv, sizeof(tmp_kv), "TMPDIR=%s", priv_tmp); child_env[ei++] = tmp_kv; }
    const char *home = getenv("HOME");
    char home_kv[512];
    if (home) { snprintf(home_kv, sizeof(home_kv), "HOME=%s", home); child_env[ei++] = home_kv; }
    char ev_kv[160], tl_kv[160], fp_kv[4200];
    snprintf(ev_kv, sizeof(ev_kv), "SAFEHOOK_EVENT=%s", fields->event_name);
    snprintf(tl_kv, sizeof(tl_kv), "SAFEHOOK_TOOL=%s", fields->tool_name);
    snprintf(fp_kv, sizeof(fp_kv), "SAFEHOOK_FILE_PATH=%s", fields->file_path);
    child_env[ei++] = ev_kv;
    child_env[ei++] = tl_kv;
    child_env[ei++] = fp_kv;
    char *cmd_kv = malloc(strlen(fields->command) + 16);
    if (cmd_kv) {
        sprintf(cmd_kv, "SAFEHOOK_CMD=%s", fields->command);
        child_env[ei++] = cmd_kv;
    }
    child_env[ei] = NULL;

    /* 3. Pipes + fork + setsid + optional kernel sandbox */
    int p_in[2], p_out[2], p_err[2];
    if (pipe(p_in) != 0 || pipe(p_out) != 0 || pipe(p_err) != 0) {
        emit_fail_closed("pipe creation failed", fields->event_name);
    }

    pid_t pid = fork();
    if (pid < 0) emit_fail_closed("fork failed", fields->event_name);

    if (pid == 0) {
        if (setsid() < 0) _exit(126); /* isolate process group for clean SIGKILL on timeout */
        if (dup2(p_in[0], STDIN_FILENO) < 0 || dup2(p_out[1], STDOUT_FILENO) < 0 || dup2(p_err[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        /* Sanitize ALL inherited FDs >= 3 (pipes, writable files, pre-opened sockets) */
        if (close_inherited_fds() != 0) {
            fprintf(stderr, "SafeHook-v2 inherited FD sanitization failed\n");
            _exit(126);
        }

        if (use_sandbox) {
            if (apply_kernel_sandbox(ro_paths, n_ro, rw_paths, n_rw, allow_net) != 0) {
                fprintf(stderr, "SafeHook-v2 kernel sandbox setup failed: %s\n", strerror(errno));
                _exit(126);
            }
        }
        execvpe(child_argv[0], child_argv, child_env);
        fprintf(stderr, "exec failed (%s): %s\n", child_argv[0], strerror(errno));
        _exit(127);
    }

    /* Parent: feed stdin (wrap mode) and close write end */
    close(p_in[0]); close(p_out[1]); close(p_err[1]);
    if (!mode_typed) {
        size_t off = 0;
        while (off < in_len) {
            ssize_t w = write(p_in[1], in_buf + off, in_len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
    }
    close(p_in[1]);

    fcntl(p_out[0], F_SETFL, O_NONBLOCK);
    fcntl(p_err[0], F_SETFL, O_NONBLOCK);

    char out_buf[65536]; size_t out_len = 0;
    char err_buf[16384]; size_t err_len = 0;
    int out_open = 1, err_open = 1;
    long long deadline = now_ms() + timeout_ms;
    int timed_out = 0;

    while (out_open || err_open) {
        long long rem = deadline - now_ms();
        if (rem <= 0) { timed_out = 1; break; }
        struct pollfd fds[2];
        int nfds = 0;
        int out_slot = -1, err_slot = -1;
        if (out_open) { out_slot = nfds; fds[nfds].fd = p_out[0]; fds[nfds].events = POLLIN; nfds++; }
        if (err_open) { err_slot = nfds; fds[nfds].fd = p_err[0]; fds[nfds].events = POLLIN; nfds++; }
        int pr = poll(fds, (nfds_t)nfds, (int)rem);
        if (pr == 0) { timed_out = 1; break; }
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (out_slot >= 0 && (fds[out_slot].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(p_out[0], out_buf + out_len, sizeof(out_buf) - 1 - out_len);
            if (r > 0) out_len += (size_t)r;
            else if (r == 0 || (r < 0 && errno != EAGAIN)) { out_open = 0; close(p_out[0]); }
        }
        if (err_slot >= 0 && (fds[err_slot].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(p_err[0], err_buf + err_len, sizeof(err_buf) - 1 - err_len);
            if (r > 0) err_len += (size_t)r;
            else if (r == 0 || (r < 0 && errno != EAGAIN)) { err_open = 0; close(p_err[0]); }
        }
    }
    if (out_open) close(p_out[0]);
    if (err_open) close(p_err[0]);

    int status = 0;
    if (timed_out) {
        kill(-pid, SIGKILL);
        waitpid(pid, &status, 0);
        cleanup_priv_tmp(priv_tmp);
        emit_fail_closed("hook timed out (process group killed)", fields->event_name);
    }

    /* Wait for child within remaining budget */
    while (waitpid(pid, &status, WNOHANG) == 0) {
        if (now_ms() >= deadline) {
            kill(-pid, SIGKILL);
            waitpid(pid, &status, 0);
            cleanup_priv_tmp(priv_tmp);
            emit_fail_closed("hook timed out after closing pipes", fields->event_name);
        }
        usleep(1000);
    }
    cleanup_priv_tmp(priv_tmp);

    out_buf[out_len] = '\0';
    err_buf[err_len] = '\0';

    if (!WIFEXITED(status)) {
        emit_fail_closed("hook terminated by signal", fields->event_name);
    }
    int rc = WEXITSTATUS(status);

    /* Trim whitespace on stdout/stderr */
    char *os_s = out_buf;
    while (*os_s == ' ' || *os_s == '\n' || *os_s == '\r' || *os_s == '\t') os_s++;
    size_t os_len = strlen(os_s);
    while (os_len > 0 && (os_s[os_len-1] == ' ' || os_s[os_len-1] == '\n' || os_s[os_len-1] == '\r' || os_s[os_len-1] == '\t')) os_s[--os_len] = '\0';

    char *es_s = err_buf;
    while (*es_s == ' ' || *es_s == '\n' || *es_s == '\r' || *es_s == '\t') es_s++;
    size_t es_len = strlen(es_s);
    while (es_len > 0 && (es_s[es_len-1] == ' ' || es_s[es_len-1] == '\n' || es_s[es_len-1] == '\r' || es_s[es_len-1] == '\t')) es_s[--es_len] = '\0';

    /* 4. Normalize all faults & silent exit 2 to canonical Fail-Closed */
    if (rc == 0) {
        if (os_len > 0) {
            if (!json_validate_object(os_s, os_len)) {
                emit_fail_closed("hook emitted malformed JSON on exit 0", fields->event_name);
            }
            HookFields out_f;
            extract_fields(os_s, os_len, &out_f);
            if (out_f.has_deny_decision) {
                emit_fail_closed("denied by hook JSON on exit 0", fields->event_name);
            }
            fwrite(os_s, 1, os_len, stdout);
            fputc('\n', stdout);
            fflush(stdout);
        }
        return 0;
    }

    if (rc == 2) {
        const char *why = es_len > 0 ? es_s : "hook exited 2 without stderr (normalized)";
        emit_fail_closed(why, fields->event_name);
    }

    char msg[256];
    snprintf(msg, sizeof(msg), "hook crashed with exit %d (%.120s)", rc, es_len > 0 ? es_s : "no stderr");
    emit_fail_closed(msg, fields->event_name);
    return 2;
}
