/* Low-overhead monotonic marker and unlocked desktop canary for ten-yards tests.
 *
 * Modes:
 *   no-fsync  Memory-locked (mlockall), writes one mark every interval without fsync.
 *   fsync     Memory-locked (mlockall), writes one mark every interval followed by fsync.
 *   canary    Ordinary unlocked process (no mlockall). On each tick it reads a few pages
 *             from a file of its own (larger than CPU cache) in rotation and performs a
 *             few milliseconds of CPU work before writing the mark.
 *
 * All modes record CLOCK_MONOTONIC, CLOCK_BOOTTIME, CLOCK_REALTIME, their cgroup path
 * from /proc/self/cgroup, page fault deltas, and start/end VmRSS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static volatile uint64_t g_work_sink = 0;

static void handle_stop(int sig) {
    (void)sig;
    g_stop = 1;
}

static int64_t clock_ns(clockid_t clk) {
    struct timespec ts;
    if (clock_gettime(clk, &ts) != 0) {
        return -1;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void read_status_kib(long *rss_kib, long *lck_kib) {
    *rss_kib = -1;
    *lck_kib = -1;
    int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return;
    }
    buf[n] = '\0';
    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        if (strncmp(line, "VmRSS:", 6) == 0) {
            *rss_kib = strtol(line + 6, NULL, 10);
        } else if (strncmp(line, "VmLck:", 6) == 0) {
            *lck_kib = strtol(line + 6, NULL, 10);
        }
        line = nl ? (nl + 1) : NULL;
    }
}

static void read_cgroup_path(char *dst, size_t cap) {
    snprintf(dst, cap, "unknown");
    int fd = open("/proc/self/cgroup", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return;
    }
    buf[n] = '\0';
    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        if (strncmp(line, "0::", 3) == 0 && line[3] != '\0') {
            size_t j = 0;
            for (const char *p = line + 3; *p != '\0' && j + 1 < cap; p++) {
                dst[j++] = (*p == ' ' || *p == '\t') ? '_' : *p;
            }
            dst[j] = '\0';
            return;
        }
        line = nl ? (nl + 1) : NULL;
    }
}

static void prefault_stack(void) {
    volatile char pad[65536];
    for (size_t i = 0; i < sizeof(pad); i += 4096) {
        pad[i] = 0;
    }
}

static int parse_i64(const char *raw, int64_t *out) {
    char *end = NULL;
    errno = 0;
    long long v = strtoll(raw, &end, 10);
    if (errno != 0 || end == raw || *end != '\0' || v < 0) {
        return -1;
    }
    *out = (int64_t)v;
    return 0;
}

static int prepare_canary_file(const char *path, size_t total_bytes, uint8_t **map_out) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        fprintf(stderr, "marker: open canary file %s: %s\n", path, strerror(errno));
        return -1;
    }
    uint8_t block[65536];
    for (size_t i = 0; i < sizeof(block); i++) {
        block[i] = (uint8_t)((i * 37U + 0x5AU) & 0xFFU);
    }
    size_t written = 0;
    while (written < total_bytes) {
        size_t chunk = total_bytes - written;
        if (chunk > sizeof(block)) {
            chunk = sizeof(block);
        }
        if (write_all(fd, (const char *)block, chunk) != 0) {
            perror("marker: write canary file");
            close(fd);
            return -1;
        }
        written += chunk;
    }
    if (fsync(fd) != 0) {
        perror("marker: fsync canary file");
        close(fd);
        return -1;
    }
    void *ptr = mmap(NULL, total_bytes, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (ptr == MAP_FAILED) {
        perror("marker: mmap canary file");
        return -1;
    }
    *map_out = (uint8_t *)ptr;
    return 0;
}

static void canary_step(const uint8_t *base, size_t total_bytes, size_t *offset,
                        size_t pages_per_tick, size_t page_size, int64_t work_ns) {
    int64_t start = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    uint64_t acc = g_work_sink;
    for (size_t p = 0; p < pages_per_tick; p++) {
        size_t off = *offset;
        /* Touch multiple cache lines across each page from the backing file. */
        for (size_t k = 0; k < page_size; k += 256) {
            acc = (acc * 1315423911ULL) ^ (uint64_t)base[off + k] ^ (uint64_t)(off + k);
        }
        off += page_size;
        if (off >= total_bytes) {
            off = 0;
        }
        *offset = off;
    }
    if (work_ns > 0 && start >= 0) {
        int64_t deadline = start + work_ns;
        while (clock_ns(CLOCK_THREAD_CPUTIME_ID) < deadline && !g_stop) {
            for (int iter = 0; iter < 512; iter++) {
                acc ^= acc << 13;
                acc ^= acc >> 7;
                acc ^= acc << 17;
            }
        }
    }
    g_work_sink = acc;
}

static void usage(void) {
    fprintf(stderr,
            "usage: marker --mode no-fsync|fsync|canary --out PATH "
            "[--interval-ms 100] [--duration-ms 0] [--count 0] [--no-mlock] "
            "[--canary-file PATH] [--canary-mib 64] [--canary-pages 16] [--work-ms 5]\n");
}

int main(int argc, char **argv) {
    const char *mode = NULL;
    const char *out_path = NULL;
    const char *canary_file = NULL;
    int64_t interval_ms = 100;
    int64_t duration_ms = 0;
    int64_t max_count = 0;
    int64_t canary_mib = 64;
    int64_t canary_pages = 16;
    int64_t work_ms = 5;
    bool use_mlock = true;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--canary-file") == 0 && i + 1 < argc) {
            canary_file = argv[++i];
        } else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
            if (parse_i64(argv[++i], &interval_ms) != 0 || interval_ms <= 0) {
                fprintf(stderr, "marker: invalid --interval-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--duration-ms") == 0 && i + 1 < argc) {
            if (parse_i64(argv[++i], &duration_ms) != 0) {
                fprintf(stderr, "marker: invalid --duration-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
            if (parse_i64(argv[++i], &max_count) != 0) {
                fprintf(stderr, "marker: invalid --count\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--canary-mib") == 0 && i + 1 < argc) {
            if (parse_i64(argv[++i], &canary_mib) != 0 || canary_mib <= 0) {
                fprintf(stderr, "marker: invalid --canary-mib\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--canary-pages") == 0 && i + 1 < argc) {
            if (parse_i64(argv[++i], &canary_pages) != 0 || canary_pages <= 0) {
                fprintf(stderr, "marker: invalid --canary-pages\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--work-ms") == 0 && i + 1 < argc) {
            if (parse_i64(argv[++i], &work_ms) != 0) {
                fprintf(stderr, "marker: invalid --work-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--no-mlock") == 0) {
            use_mlock = false;
        } else {
            usage();
            return 2;
        }
    }

    if (!mode || !out_path) {
        usage();
        return 2;
    }
    bool do_fsync = false;
    bool is_canary = false;
    if (strcmp(mode, "fsync") == 0) {
        do_fsync = true;
    } else if (strcmp(mode, "canary") == 0) {
        is_canary = true;
        use_mlock = false;
        if (!canary_file) {
            fprintf(stderr, "marker: --mode canary requires --canary-file\n");
            return 2;
        }
    } else if (strcmp(mode, "no-fsync") != 0) {
        fprintf(stderr, "marker: --mode must be no-fsync, fsync, or canary\n");
        return 2;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop;
    sigemptyset(&sa.sa_mask);
    /* No SA_RESTART so clock_nanosleep returns promptly on SIGTERM/SIGINT. */
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) {
        perror("marker: sigaction");
        return 1;
    }

    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *canary_map = NULL;
    size_t canary_bytes = 0;
    size_t canary_offset = 0;
    if (is_canary) {
        canary_bytes = (size_t)canary_mib * 1024ULL * 1024ULL;
        if (prepare_canary_file(canary_file, canary_bytes, &canary_map) != 0) {
            return 1;
        }
    }

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        fprintf(stderr, "marker: open %s: %s\n", out_path, strerror(errno));
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }

    /* Warm up code paths, libc buffers, and stack pages before locking memory. */
    if (!is_canary) {
        prefault_stack();
    }
    char line[768];
    int64_t warm_m = clock_ns(CLOCK_MONOTONIC);
    int64_t warm_b = clock_ns(CLOCK_BOOTTIME);
    int64_t warm_w = clock_ns(CLOCK_REALTIME);
    if (warm_m < 0 || warm_b < 0 || warm_w < 0) {
        perror("marker: clock_gettime");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }
    int warm_len = snprintf(line, sizeof(line), "0\t%lld\t%lld\t%lld\t%lld\t0\t0\n",
                            (long long)warm_m, (long long)warm_m,
                            (long long)warm_b, (long long)warm_w);
    if (warm_len <= 0 || write_all(fd, line, (size_t)warm_len) != 0) {
        perror("marker: warmup write");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }
    if (do_fsync && fsync(fd) != 0) {
        perror("marker: warmup fsync");
        close(fd);
        return 1;
    }
    struct timespec warm_ts;
    int64_t warm_until = warm_m + 1000000LL;
    warm_ts.tv_sec = (time_t)(warm_until / 1000000000LL);
    warm_ts.tv_nsec = (long)(warm_until % 1000000000LL);
    (void)clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &warm_ts, NULL);
    struct rusage ru_start, ru_end;
    (void)getrusage(RUSAGE_SELF, &ru_start);

    if (ftruncate(fd, 0) != 0 || lseek(fd, 0, SEEK_SET) != 0) {
        perror("marker: reset output");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }

    if (use_mlock) {
        if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) {
            fprintf(stderr, "marker: mlockall(MCL_CURRENT|MCL_FUTURE) failed: %s\n",
                    strerror(errno));
            close(fd);
            return 1;
        }
    }

    long rss_start_kib = -1;
    long lck_kib = -1;
    read_status_kib(&rss_start_kib, &lck_kib);
    char cgroup_path[320];
    read_cgroup_path(cgroup_path, sizeof(cgroup_path));

    int64_t interval_ns = interval_ms * 1000000LL;
    int64_t work_ns = work_ms * 1000000LL;
    int64_t start_mono = clock_ns(CLOCK_MONOTONIC);
    int64_t start_boot = clock_ns(CLOCK_BOOTTIME);
    int64_t start_wall = clock_ns(CLOCK_REALTIME);
    int64_t end_mono_limit = duration_ms > 0 ? (start_mono + duration_ms * 1000000LL) : 0;

    int hdr_len = snprintf(
        line, sizeof(line),
        "# marks v1 mode=%s interval_ns=%lld mlock=%s pid=%ld cgroup=%s "
        "start_mono_ns=%lld start_boot_ns=%lld start_wall_ns=%lld "
        "rss_start_kib=%ld lck_kib=%ld\n"
        "seq\ttarget_mono_ns\twake_mono_ns\tboot_ns\twall_ns\tprev_done_mono_ns\tprev_write_ns\n",
        mode, (long long)interval_ns, use_mlock ? "yes" : "no", (long)getpid(), cgroup_path,
        (long long)start_mono, (long long)start_boot, (long long)start_wall,
        rss_start_kib, lck_kib);
    if (hdr_len <= 0 || (size_t)hdr_len >= sizeof(line) ||
        write_all(fd, line, (size_t)hdr_len) != 0) {
        perror("marker: header write");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }
    if (do_fsync && fsync(fd) != 0) {
        perror("marker: header fsync");
        close(fd);
        return 1;
    }

    if (getrusage(RUSAGE_SELF, &ru_start) != 0) {
        perror("marker: getrusage start");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }

    int64_t target = start_mono + interval_ns;
    int64_t prev_done = 0;
    int64_t prev_write = 0;
    int64_t count = 0;
    int64_t last_seq = -1;

    for (int64_t seq = 0; !g_stop; seq++) {
        if (max_count > 0 && seq >= max_count) {
            break;
        }
        if (end_mono_limit > 0 && seq > 0 && target > end_mono_limit) {
            break;
        }
        struct timespec ts;
        ts.tv_sec = (time_t)(target / 1000000000LL);
        ts.tv_nsec = (long)(target % 1000000000LL);
        int rc;
        do {
            rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
        } while (rc == EINTR && !g_stop);
        if (g_stop) {
            break;
        }
        if (rc != 0) {
            fprintf(stderr, "marker: clock_nanosleep: %s\n", strerror(rc));
            close(fd);
            if (canary_map) {
                munmap(canary_map, canary_bytes);
            }
            return 1;
        }

        int64_t wake = clock_ns(CLOCK_MONOTONIC);
        int64_t boot = clock_ns(CLOCK_BOOTTIME);
        int64_t wall = clock_ns(CLOCK_REALTIME);
        if (is_canary) {
            canary_step(canary_map, canary_bytes, &canary_offset,
                        (size_t)canary_pages, page_size, work_ns);
        }
        int len = snprintf(line, sizeof(line),
                           "%lld\t%lld\t%lld\t%lld\t%lld\t%lld\t%lld\n",
                           (long long)seq, (long long)target, (long long)wake,
                           (long long)boot, (long long)wall,
                           (long long)prev_done, (long long)prev_write);
        if (len <= 0 || (size_t)len >= sizeof(line) ||
            write_all(fd, line, (size_t)len) != 0) {
            perror("marker: mark write");
            close(fd);
            if (canary_map) {
                munmap(canary_map, canary_bytes);
            }
            return 1;
        }
        if (do_fsync && fsync(fd) != 0) {
            perror("marker: mark fsync");
            close(fd);
            return 1;
        }
        int64_t done = clock_ns(CLOCK_MONOTONIC);
        prev_write = done - wake;
        prev_done = done;
        last_seq = seq;
        count = seq + 1;

        int64_t next_grid = target + interval_ns;
        target = (done < next_grid) ? next_grid : (done + interval_ns);
    }

    if (getrusage(RUSAGE_SELF, &ru_end) != 0) {
        perror("marker: getrusage end");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }

    long rss_end_kib = -1;
    long lck_end_kib = -1;
    read_status_kib(&rss_end_kib, &lck_end_kib);

    int64_t end_mono = clock_ns(CLOCK_MONOTONIC);
    int64_t end_boot = clock_ns(CLOCK_BOOTTIME);
    int64_t end_wall = clock_ns(CLOCK_REALTIME);
    long minflt_delta = ru_end.ru_minflt - ru_start.ru_minflt;
    long majflt_delta = ru_end.ru_majflt - ru_start.ru_majflt;

    int end_len = snprintf(
        line, sizeof(line),
        "# end count=%lld last_seq=%lld last_done_mono_ns=%lld last_write_ns=%lld "
        "end_mono_ns=%lld end_boot_ns=%lld end_wall_ns=%lld "
        "minflt_delta=%ld majflt_delta=%ld rss_end_kib=%ld lck_end_kib=%ld\n",
        (long long)count, (long long)last_seq,
        (long long)prev_done, (long long)prev_write,
        (long long)end_mono, (long long)end_boot, (long long)end_wall,
        minflt_delta, majflt_delta, rss_end_kib, lck_end_kib);
    if (end_len <= 0 || (size_t)end_len >= sizeof(line) ||
        write_all(fd, line, (size_t)end_len) != 0) {
        perror("marker: footer write");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }
    if (fsync(fd) != 0) {
        perror("marker: footer fsync");
        close(fd);
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }
    if (close(fd) != 0) {
        perror("marker: close");
        if (canary_map) {
            munmap(canary_map, canary_bytes);
        }
        return 1;
    }
    if (canary_map) {
        munmap(canary_map, canary_bytes);
    }
    return 0;
}
