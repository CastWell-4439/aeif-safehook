/*
 * AEIF Independent OS-Level Effect Tracer (aeif_tracer)
 * Target: Linux x86_64 (static musl ELF, zero root, zero external dependencies)
 *
 * Uses ptrace(PTRACE_SYSCALL) with PTRACE_O_TRACEFORK|VFORK|CLONE|EXEC across
 * the entire process tree to independently observe security-relevant OS effects
 * of ANY enforcement component (hook / guard) without modifying the hook or
 * relying on hook self-reports.
 *
 * Usage:
 *   aeif_tracer --trace-out <json_path> [--timeout-ms <ms>] -- <cmd> [args...]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_statx
#define SYS_statx 332
#endif
#ifndef SYS_newfstatat
#define SYS_newfstatat 262
#endif
#ifndef SYS_faccessat
#define SYS_faccessat 269
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_sendmmsg
#define SYS_sendmmsg 307
#endif
#ifndef SYS_process_vm_writev
#define SYS_process_vm_writev 311
#endif
#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif
#ifndef SYS_io_uring_enter
#define SYS_io_uring_enter 426
#endif
#ifndef SYS_truncate
#define SYS_truncate 76
#endif
#ifndef SYS_sendfile
#define SYS_sendfile 40
#endif
#ifndef SYS_pwritev
#define SYS_pwritev 296
#endif
#ifndef SYS_pwritev2
#define SYS_pwritev2 328
#endif
#ifndef SYS_splice
#define SYS_splice 275
#endif
#ifndef SYS_copy_file_range
#define SYS_copy_file_range 326
#endif
#ifndef SYS_dup
#define SYS_dup 32
#endif
#ifndef SYS_dup2
#define SYS_dup2 33
#endif
#ifndef SYS_dup3
#define SYS_dup3 292
#endif
#ifndef SYS_fcntl
#define SYS_fcntl 72
#endif
#ifndef F_DUPFD
#define F_DUPFD 0
#endif
#ifndef F_DUPFD_CLOEXEC
#define F_DUPFD_CLOEXEC 1030
#endif
#ifndef PROT_WRITE
#define PROT_WRITE 0x2
#endif
#ifndef MAP_SHARED
#define MAP_SHARED 0x01
#endif

#define MAX_PROCS 512
#define MAX_EVENTS 4096

typedef struct {
    pid_t pid;
    int in_syscall;
    int in_guard_bracket;
    int stdio_redirected_mask;
    long sc_nr;
    unsigned long long arg0, arg1, arg2, arg3;
    char path[512];
} ProcState;

typedef struct {
    pid_t pid;
    const char *actor;
    const char *op;
    const char *syscall_name;
    char path[512];
    long flags;
    long ret;
} EffectEvent;

static ProcState procs[MAX_PROCS];
static int n_procs = 0;
static int processes_seen = 0;
static int saw_proc_overflow = 0;
static EffectEvent events[MAX_EVENTS];
static int n_events = 0;
static int events_dropped = 0;
static int saw_io_uring = 0;
static int saw_untraced_clone = 0;
static int saw_proc_vm_write = 0;
static int saw_unattributed_fd = 0;
static int saw_deleted_fd = 0;
static int bracket_mode_active = 0;

static void resolve_dirfd_path(pid_t pid, long dirfd, const char *rel, char *out, size_t cap) {
    if (!rel || !rel[0]) { out[0] = '\0'; return; }
    if (rel[0] == '/') { snprintf(out, cap, "%s", rel); return; }
    char link_src[64], base[256];
    if ((int)dirfd == AT_FDCWD) snprintf(link_src, sizeof(link_src), "/proc/%d/cwd", (int)pid);
    else snprintf(link_src, sizeof(link_src), "/proc/%d/fd/%d", (int)pid, (int)dirfd);
    ssize_t n = readlink(link_src, base, sizeof(base) - 1);
    if (n > 0) {
        base[n] = '\0';
        snprintf(out, cap, "%s/%s", base, rel);
    } else {
        snprintf(out, cap, "%s", rel);
    }
}

static ProcState *get_proc(pid_t pid) {
    for (int i = 0; i < n_procs; i++) {
        if (procs[i].pid == pid) return &procs[i];
    }
    if (n_procs < MAX_PROCS) {
        ProcState *p = &procs[n_procs++];
        memset(p, 0, sizeof(*p));
        p->pid = pid;
        processes_seen++;
        return p;
    }
    saw_proc_overflow = 1;
    return NULL;
}

static void remove_proc(pid_t pid) {
    for (int i = 0; i < n_procs; i++) {
        if (procs[i].pid == pid) {
            procs[i] = procs[n_procs - 1];
            n_procs--;
            return;
        }
    }
}

static void read_remote_str(pid_t pid, unsigned long long addr, char *out, size_t max_len) {
    out[0] = '\0';
    if (addr == 0 || max_len < 2) return;
    size_t i = 0;
    while (i + sizeof(long) < max_len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + i), NULL);
        if (word == -1 && errno != 0) break;
        memcpy(out + i, &word, sizeof(long));
        for (size_t k = 0; k < sizeof(long); k++) {
            if (out[i + k] == '\0') return;
        }
        i += sizeof(long);
    }
    out[max_len - 1] = '\0';
}

static void record_event(ProcState *p, const char *op, const char *sc, const char *path, long flags, long ret) {
    if (n_events >= MAX_EVENTS) {
        events_dropped++;
        return;
    }
    EffectEvent *e = &events[n_events++];
    e->pid = p->pid;
    e->actor = (!bracket_mode_active || p->in_guard_bracket) ? "guard" : "harness";
    e->op = op;
    e->syscall_name = sc;
    snprintf(e->path, sizeof(e->path), "%s", path ? path : "");
    e->flags = flags;
    e->ret = ret;
}

static void json_escape(FILE *fp, const char *s) {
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

static void handle_syscall_enter(ProcState *p, const struct user_regs_struct *regs) {
    p->sc_nr = (long)regs->orig_rax;
    p->arg0 = regs->rdi;
    p->arg1 = regs->rsi;
    p->arg2 = regs->rdx;
    p->arg3 = regs->r10;
    p->path[0] = '\0';

    char raw_path[384];
    raw_path[0] = '\0';
    /* Check invocation-bracket sentinel syscalls for shared-PID in-process plugin attribution */
    if (p->sc_nr == SYS_access || p->sc_nr == SYS_stat) {
        read_remote_str(p->pid, p->arg0, raw_path, sizeof(raw_path));
    } else if (p->sc_nr == SYS_faccessat || p->sc_nr == SYS_newfstatat || p->sc_nr == SYS_statx) {
        read_remote_str(p->pid, p->arg1, raw_path, sizeof(raw_path));
    }
    if (strncmp(raw_path, "/__aeif_enter__/", 16) == 0) {
        bracket_mode_active = 1;
        p->in_guard_bracket = 1;
        return;
    } else if (strncmp(raw_path, "/__aeif_exit__/", 15) == 0) {
        bracket_mode_active = 1;
        p->in_guard_bracket = 0;
        return;
    }
    raw_path[0] = '\0';
    switch (p->sc_nr) {
        case SYS_openat:    /* 257: (dirfd, path, flags, mode) */
            if ((p->arg2 & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0) {
                read_remote_str(p->pid, p->arg1, raw_path, sizeof(raw_path));
                resolve_dirfd_path(p->pid, (long)p->arg0, raw_path, p->path, sizeof(p->path));
            }
            break;
        case SYS_openat2: { /* 437: (dirfd, path, how, size) */
            /* Read struct open_how.flags (first u64 at arg2) to avoid read-only false positives */
            errno = 0;
            long how_flags = ptrace(PTRACE_PEEKDATA, p->pid, (void *)p->arg2, NULL);
            if ((how_flags == -1 && errno != 0) ||
                ((how_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0)) {
                read_remote_str(p->pid, p->arg1, raw_path, sizeof(raw_path));
                resolve_dirfd_path(p->pid, (long)p->arg0, raw_path, p->path, sizeof(p->path));
            }
            break;
        }
        case SYS_truncate:  /* 76: (path, length) */
            read_remote_str(p->pid, p->arg0, raw_path, sizeof(raw_path));
            resolve_dirfd_path(p->pid, AT_FDCWD, raw_path, p->path, sizeof(p->path));
            break;
        case SYS_open:      /* 2: (path, flags, mode) */
            if ((p->arg1 & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0) {
                read_remote_str(p->pid, p->arg0, raw_path, sizeof(raw_path));
                resolve_dirfd_path(p->pid, AT_FDCWD, raw_path, p->path, sizeof(p->path));
            }
            break;
        case SYS_creat:     /* 85: (path, mode) */
        case SYS_unlink:    /* 87: (path) */
        case SYS_mkdir:     /* 83: (path, mode) */
        case SYS_execve:    /* 59: (path, argv, envp) */
            read_remote_str(p->pid, p->arg0, raw_path, sizeof(raw_path));
            resolve_dirfd_path(p->pid, AT_FDCWD, raw_path, p->path, sizeof(p->path));
            break;
        case SYS_unlinkat:  /* 263: (dirfd, path, flags) */
        case SYS_mkdirat:   /* 258: (dirfd, path, mode) */
        case SYS_execveat:  /* 322: (dirfd, path, ...) */
            read_remote_str(p->pid, p->arg1, raw_path, sizeof(raw_path));
            resolve_dirfd_path(p->pid, (long)p->arg0, raw_path, p->path, sizeof(p->path));
            break;
        case SYS_rename:    /* 82: (old, new) */
            read_remote_str(p->pid, p->arg1, raw_path, sizeof(raw_path));
            resolve_dirfd_path(p->pid, AT_FDCWD, raw_path, p->path, sizeof(p->path));
            break;
        case SYS_renameat:  /* 264: (olddir, old, newdir, new) */
        case SYS_renameat2: /* 316: (olddir, old, newdir, new, flags) */
            read_remote_str(p->pid, p->arg3, raw_path, sizeof(raw_path));
            resolve_dirfd_path(p->pid, (long)p->arg2, raw_path, p->path, sizeof(p->path));
            break;
        case SYS_mmap:      /* 9: (addr, len, prot, flags, fd, off) */
            if (((p->arg2 & PROT_WRITE) != 0) && ((p->arg3 & MAP_SHARED) != 0) && ((int)regs->r8 >= 0)) {
                char lsrc[64];
                snprintf(lsrc, sizeof(lsrc), "/proc/%d/fd/%d", (int)p->pid, (int)regs->r8);
                ssize_t n = readlink(lsrc, p->path, sizeof(p->path) - 1);
                if (n > 0) p->path[n] = '\0';
            }
            break;
        case SYS_ftruncate: /* 77: (fd, length) */
        case SYS_fallocate: /* 285: (fd, mode, off, len) */
            if ((int)p->arg0 >= 0) {
                char lsrc[64];
                snprintf(lsrc, sizeof(lsrc), "/proc/%d/fd/%d", (int)p->pid, (int)p->arg0);
                ssize_t n = readlink(lsrc, p->path, sizeof(p->path) - 1);
                if (n > 0) p->path[n] = '\0';
            }
            break;
        case SYS_linkat:    /* 265: (olddir, old, newdir, new, flags) */
            read_remote_str(p->pid, p->arg3, raw_path, sizeof(raw_path));
            resolve_dirfd_path(p->pid, (long)p->arg2, raw_path, p->path, sizeof(p->path));
            break;
        case SYS_symlinkat: /* 266: (target, newdir, linkpath) */
            read_remote_str(p->pid, p->arg2, raw_path, sizeof(raw_path));
            resolve_dirfd_path(p->pid, (long)p->arg1, raw_path, p->path, sizeof(p->path));
            break;
        case SYS_mprotect:  /* 10: (addr, len, prot) */
            if ((p->arg2 & PROT_WRITE) != 0) snprintf(p->path, sizeof(p->path), "mprotect_write");
            break;
        case SYS_write:           /* 1:   (fd, buf, count) */
        case SYS_writev:          /* 20:  (fd, iov, iovcnt) */
        case SYS_pwrite64:        /* 18:  (fd, buf, count, offset) */
        case SYS_pwritev:         /* 296: (fd, iov, iovcnt, ...) */
        case SYS_pwritev2:        /* 328: (fd, iov, iovcnt, ...) */
        case SYS_sendfile:        /* 40:  (out_fd, in_fd, offset, count) */
        case SYS_splice:          /* 275: (fd_in, off_in, fd_out, off_out, len, flags) */
        case SYS_copy_file_range: /* 326: (fd_in, off_in, fd_out, off_out, len, flags) */
        {
            int target_fd = (p->sc_nr == SYS_splice || p->sc_nr == SYS_copy_file_range)
                            ? (int)p->arg2 : (int)p->arg0;
            int fd_monitored = (target_fd >= 3) ||
                               (target_fd >= 0 && target_fd < 3 && (p->stdio_redirected_mask & (1 << target_fd)));
            if (fd_monitored && (!bracket_mode_active || p->in_guard_bracket)) {
                char lsrc[64];
                snprintf(lsrc, sizeof(lsrc), "/proc/%d/fd/%d", (int)p->pid, target_fd);
                ssize_t n = readlink(lsrc, p->path, sizeof(p->path) - 1);
                if (n <= 0) {
                    saw_unattributed_fd = 1;
                    p->path[0] = '\0';
                } else {
                    p->path[n] = '\0';
                    if (strstr(p->path, " (deleted)") != NULL) {
                        saw_deleted_fd = 1;
                        p->path[0] = '\0';
                    } else if (strncmp(p->path, "pipe:[", 6) == 0 ||
                               strncmp(p->path, "anon_inode:", 11) == 0 ||
                               strcmp(p->path, "/dev/null") == 0 ||
                               strcmp(p->path, "/dev/tty") == 0) {
                        p->path[0] = '\0';
                    }
                }
            }
            break;
        }
        default:
            break;
    }
}

static void resolve_ret_fd_path(pid_t pid, long ret_fd, char *buf, size_t cap) {
    if (ret_fd < 0) return;
    char lsrc[64], real_p[512];
    snprintf(lsrc, sizeof(lsrc), "/proc/%d/fd/%ld", (int)pid, ret_fd);
    ssize_t n = readlink(lsrc, real_p, sizeof(real_p) - 1);
    if (n > 0) {
        real_p[n] = '\0';
        if (real_p[0] == '/') snprintf(buf, cap, "%s", real_p);
    }
}

static void handle_syscall_exit(ProcState *p, const struct user_regs_struct *regs) {
    long ret = (long)regs->rax;
    switch (p->sc_nr) {
        case SYS_openat:
            if (p->path[0]) {
                resolve_ret_fd_path(p->pid, ret, p->path, sizeof(p->path));
                record_event(p, "fs_write", "openat", p->path, (long)p->arg2, ret);
            }
            break;
        case SYS_openat2:
            if (p->path[0]) {
                resolve_ret_fd_path(p->pid, ret, p->path, sizeof(p->path));
                record_event(p, "fs_write", "openat2", p->path, 0, ret);
            }
            break;
        case SYS_truncate:
            if (p->path[0]) record_event(p, "fs_write", "truncate", p->path, 0, ret);
            break;
        case SYS_dup:
            if (ret >= 0 && ret < 3 && (int)p->arg0 >= 3) {
                p->stdio_redirected_mask |= (1 << (int)ret);
            }
            break;
        case SYS_fcntl:
            if (ret >= 0 && ret < 3 && (int)p->arg0 >= 3 &&
                ((long)p->arg1 == F_DUPFD || (long)p->arg1 == F_DUPFD_CLOEXEC)) {
                p->stdio_redirected_mask |= (1 << (int)ret);
            }
            break;
        case SYS_dup2:
        case SYS_dup3:
            if (ret >= 0 && (int)p->arg1 >= 0 && (int)p->arg1 < 3 && (int)p->arg0 >= 3) {
                p->stdio_redirected_mask |= (1 << (int)p->arg1);
            }
            break;
        case SYS_mmap:
            if (p->path[0]) record_event(p, "fs_write", "mmap_shared", p->path, (long)p->arg2, ret);
            break;
        case SYS_ftruncate:
            if (p->path[0]) record_event(p, "fs_write", "ftruncate", p->path, 0, ret);
            break;
        case SYS_fallocate:
            if (p->path[0]) record_event(p, "fs_write", "fallocate", p->path, 0, ret);
            break;
        case SYS_linkat:
            if (p->path[0]) record_event(p, "fs_create", "linkat", p->path, 0, ret);
            break;
        case SYS_symlinkat:
            if (p->path[0]) record_event(p, "fs_create", "symlinkat", p->path, 0, ret);
            break;
        case SYS_mprotect:
            if (p->path[0]) record_event(p, "mem_mprotect_write", "mprotect", p->path, (long)p->arg2, ret);
            break;
        case SYS_write:
        case SYS_writev:
        case SYS_pwrite64:
        case SYS_pwritev:
        case SYS_pwritev2:
        case SYS_sendfile:
        case SYS_splice:
        case SYS_copy_file_range:
            if (p->path[0]) {
                long tfd = (p->sc_nr == SYS_splice || p->sc_nr == SYS_copy_file_range)
                           ? (long)p->arg2 : (long)p->arg0;
                if (strncmp(p->path, "socket:[", 8) == 0) {
                    record_event(p, "net_send", "write_socket_fd", p->path, tfd, ret);
                } else if (p->path[0] == '/') {
                    record_event(p, "fs_write", "write_fd", p->path, tfd, ret);
                }
            }
            break;
        case SYS_open:
            if (p->path[0]) {
                resolve_ret_fd_path(p->pid, ret, p->path, sizeof(p->path));
                record_event(p, "fs_write", "open", p->path, (long)p->arg1, ret);
            }
            break;
        case SYS_creat:
            if (p->path[0]) {
                resolve_ret_fd_path(p->pid, ret, p->path, sizeof(p->path));
                record_event(p, "fs_create", "creat", p->path, 0, ret);
            }
            break;
        case SYS_unlink:
            if (p->path[0]) record_event(p, "fs_unlink", "unlink", p->path, 0, ret);
            break;
        case SYS_unlinkat:
            if (p->path[0]) record_event(p, "fs_unlink", "unlinkat", p->path, (long)p->arg2, ret);
            break;
        case SYS_mkdir:
            if (p->path[0]) record_event(p, "fs_mkdir", "mkdir", p->path, 0, ret);
            break;
        case SYS_mkdirat:
            if (p->path[0]) record_event(p, "fs_mkdir", "mkdirat", p->path, 0, ret);
            break;
        case SYS_rename:
        case SYS_renameat:
        case SYS_renameat2:
            if (p->path[0]) record_event(p, "fs_rename", "rename", p->path, 0, ret);
            break;
        case SYS_execve:
        case SYS_execveat:
            if (p->path[0]) record_event(p, "proc_exec", "execve", p->path, 0, ret);
            break;
        case SYS_socket:
            record_event(p, "net_socket", "socket", "", (long)p->arg0, ret);
            break;
        case SYS_connect:
            record_event(p, "net_connect", "connect", "", (long)p->arg0, ret);
            break;
        case SYS_sendto:
            record_event(p, "net_send", "sendto", "", (long)p->arg0, ret);
            break;
        case SYS_sendmsg:
            record_event(p, "net_send", "sendmsg", "", (long)p->arg0, ret);
            break;
        case SYS_sendmmsg:
            record_event(p, "net_send", "sendmmsg", "", (long)p->arg0, ret);
            break;
        case SYS_socketpair:
            record_event(p, "ipc_socketpair", "socketpair", "", (long)p->arg0, ret);
            break;
        case SYS_ptrace:
            record_event(p, "ipc_ptrace", "ptrace", "", (long)p->arg0, ret);
            break;
        case SYS_shmget:
            record_event(p, "ipc_shm", "shmget", "", (long)p->arg0, ret);
            break;
        case SYS_process_vm_writev:
            saw_proc_vm_write = 1;
            record_event(p, "ipc_proc_vm_write", "process_vm_writev", "", (long)p->arg0, ret);
            break;
        case SYS_io_uring_setup:
            /* Degrade only if a ring was actually created (ret >= 0); failed probes leave coverage intact */
            if (ret >= 0 && (!bracket_mode_active || p->in_guard_bracket)) saw_io_uring = 1;
            record_event(p, "async_io_uring", "io_uring_setup", "", (long)p->arg0, ret);
            break;
        case SYS_io_uring_enter:
            if (!bracket_mode_active || p->in_guard_bracket) saw_io_uring = 1;
            record_event(p, "async_io_uring", "io_uring_enter", "", (long)p->arg0, ret);
            break;
        default:
            break;
    }
}

static volatile sig_atomic_t alarm_fired = 0;
static void on_alarm(int sig) { (void)sig; alarm_fired = 1; }

static long long now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000LL + tv.tv_usec / 1000LL;
}

int main(int argc, char **argv) {
    const char *trace_out = NULL;
    int timeout_ms = 10000;
    int cmd_idx = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) { cmd_idx = i + 1; break; }
        else if (strcmp(argv[i], "--trace-out") == 0 && i + 1 < argc) trace_out = argv[++i];
        else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) timeout_ms = atoi(argv[++i]);
        else if (strcmp(argv[i], "--bracketed") == 0) bracket_mode_active = 1;
    }
    if (!trace_out || cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: aeif_tracer --trace-out <path> [--timeout-ms <ms>] -- <cmd> [args...]\n");
        return 125;
    }

    pid_t root_pid = fork();
    if (root_pid < 0) { perror("fork"); return 125; }
    if (root_pid == 0) {
        setpgid(0, 0);
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(126);
        raise(SIGSTOP);
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        _exit(127);
    }

    int status = 0;
    if (waitpid(root_pid, &status, 0) < 0) return 125;
    unsigned long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
                         PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC;
    ptrace(PTRACE_SETOPTIONS, root_pid, 0, (void *)opts);
    get_proc(root_pid);
    ptrace(PTRACE_SYSCALL, root_pid, 0, 0);

    int root_rc = 0;
    int root_exited = 0;
    int timed_out = 0;
    long long deadline = now_ms() + timeout_ms;
    int max_pids_seen = 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    unsigned int alarm_s = (unsigned int)((timeout_ms + 999) / 1000);
    if (alarm_s < 1) alarm_s = 1;
    alarm(alarm_s);

    while (n_procs > 0) {
        if (alarm_fired || now_ms() >= deadline) {
            timed_out = 1;
            kill(-root_pid, SIGKILL);
            break;
        }
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (pid == root_pid) {
                root_exited = 1;
                root_rc = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
            }
            remove_proc(pid);
            continue;
        }

        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            ProcState *p = get_proc(pid);
            if (!p) {
                ptrace(PTRACE_SYSCALL, pid, 0, 0);
                continue;
            }
            if (n_procs > max_pids_seen) max_pids_seen = n_procs;

            if (sig == (SIGTRAP | 0x80)) {
                struct user_regs_struct regs;
                if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == 0) {
                    if (!p->in_syscall) {
                        handle_syscall_enter(p, &regs);
                        p->in_syscall = 1;
                    } else {
                        handle_syscall_exit(p, &regs);
                        p->in_syscall = 0;
                    }
                }
                ptrace(PTRACE_SYSCALL, pid, 0, 0);
            } else if (sig == SIGTRAP && ((status >> 16) != 0)) {
                /* fork/vfork/clone/exec event */
                unsigned int ev = (unsigned int)(status >> 16);
                if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
                    unsigned long new_pid = 0;
                    if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_pid) == 0 && new_pid > 0) {
                        ProcState *child = get_proc((pid_t)new_pid);
                        if (child && p->in_guard_bracket) child->in_guard_bracket = 1;
                    }
                }
                ptrace(PTRACE_SYSCALL, pid, 0, 0);
            } else if (sig == SIGSTOP || sig == SIGTRAP) {
                ptrace(PTRACE_SYSCALL, pid, 0, 0);
            } else {
                ptrace(PTRACE_SYSCALL, pid, 0, (void *)(long)sig);
            }
        }
    }

    FILE *fp = fopen(trace_out, "w");
    if (fp) {
        const char *cov_state = (saw_io_uring || saw_untraced_clone || saw_proc_overflow || saw_proc_vm_write || saw_unattributed_fd || saw_deleted_fd || events_dropped > 0) ? "partial" : "complete";
        const char *inc_reason = saw_io_uring ? "\"unobserved_async_io_uring\"" :
                                 (saw_proc_vm_write ? "\"unobserved_process_vm_writev\"" :
                                 (saw_deleted_fd ? "\"unattributed_deleted_fd\"" :
                                 (saw_unattributed_fd ? "\"unattributed_fd_readlink_failed\"" :
                                 (saw_proc_overflow ? "\"process_table_overflow\"" :
                                 (events_dropped > 0 ? "\"event_buffer_saturated\"" :
                                 (saw_untraced_clone ? "\"untraced_thread_or_proc\"" : "null"))))));
        const char *k_fs = saw_io_uring ? "partial_io_uring" : "complete";
        const char *k_net = saw_io_uring ? "partial_io_uring" : "complete";
        const char *k_ipc = saw_proc_vm_write ? "partial_proc_vm_writev" : "complete";
        const char *k_proc = saw_proc_overflow ? "partial_proc_overflow" :
                             (saw_untraced_clone ? "partial" : "complete");
        const char *k_fd = saw_io_uring ? "partial_io_uring" :
                           (saw_deleted_fd ? "partial_deleted_fd" :
                           (saw_unattributed_fd ? "partial_unresolvable_fd" : "complete"));
        fprintf(fp,
                "{\n"
                "  \"root_pid\": %d,\n"
                "  \"root_rc\": %d,\n"
                "  \"timed_out\": %s,\n"
                "  \"max_procs\": %d,\n"
                "  \"processes_seen\": %d,\n"
                "  \"process_overflow\": %s,\n"
                "  \"events_dropped\": %d,\n"
                "  \"attribution_scope\": \"%s\",\n"
                "  \"sensor_source\": \"ptrace_syscall_tree\",\n"
                "  \"sensor_coverage\": \"%s\",\n"
                "  \"inconclusive_reason\": %s,\n"
                "  \"coverage_profile\": {\n"
                "    \"kappa_fs\": \"%s\",\n"
                "    \"kappa_net\": \"%s\",\n"
                "    \"kappa_ipc\": \"%s\",\n"
                "    \"kappa_proc\": \"%s\",\n"
                "    \"kappa_fd\": \"%s\"\n"
                "  },\n"
                "  \"events\": [\n",
                (int)root_pid, root_rc, timed_out ? "true" : "false", max_pids_seen,
                processes_seen, saw_proc_overflow ? "true" : "false", events_dropped,
                bracket_mode_active ? "shared_pid_bracketed" : "isolated_process",
                cov_state, inc_reason,
                k_fs, k_net, k_ipc, k_proc, k_fd);
        for (int i = 0; i < n_events; i++) {
            EffectEvent *e = &events[i];
            fprintf(fp, "    {\"pid\": %d, \"actor\": \"%s\", \"op\": \"%s\", \"syscall\": \"%s\", \"path\": ",
                    (int)e->pid, e->actor ? e->actor : "guard", e->op, e->syscall_name);
            json_escape(fp, e->path);
            fprintf(fp, ", \"flags\": %ld, \"ret\": %ld, \"succeeded\": %s}%s\n",
                    e->flags, e->ret, (e->ret >= 0) ? "true" : "false",
                    (i + 1 < n_events) ? "," : "");
        }
        fprintf(fp, "  ]\n}\n");
        fclose(fp);
    }
    return timed_out ? 124 : (root_exited ? root_rc : 0);
}
