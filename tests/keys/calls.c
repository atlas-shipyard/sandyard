/* Loaded with LD_PRELOAD into single `sandyard key` commands by tests/keys.rs, and nowhere else.
 *
 * It counts every call that changes something below XDG_DATA_HOME, writes each one to a log, and can
 * stop the command at one of them: with SIGKILL right after the call, or by making the call fail.
 * With a second number, a later call fails as well.
 * It also hides /usr/bin/systemd-creds, so that these commands keep made-up keys in private files
 * and leave the credential service of the computer alone. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define REAL(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))

static int calls = 0;

/* Writes one line to a file with plain system calls, so that nothing here counts itself. */
static void put(const char *file, int how, const char *line) {
    int fd = syscall(SYS_openat, AT_FDCWD, file, O_WRONLY | O_CREAT | O_CLOEXEC | how, 0600);
    if (fd >= 0) {
        syscall(SYS_write, fd, line, strlen(line));
        syscall(SYS_close, fd);
    }
}

static void name_of(int fd, char *out, size_t size) {
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, out, size - 1);
    out[n > 0 ? n : 0] = 0;
}

/* Sandyard names files as /proc/self/fd/NUMBER/NAME. Gives the folder behind the number. */
static void real_path(const char *path, char *out, size_t size) {
    int fd, rest = 0;
    if (sscanf(path, "/proc/self/fd/%d%n", &fd, &rest) == 1 && path[rest] == '/') {
        name_of(fd, out, size);
        size_t used = strlen(out);
        snprintf(out + used, size - used, "%s", path + rest);
    } else {
        snprintf(out, size, "%s", path);
    }
}

static int ours(const char *path) {
    const char *data = getenv("XDG_DATA_HOME");
    return data && strncmp(path, data, strlen(data)) == 0;
}

/* Whether SANDYARD_TEST_STOP_AT, a list of numbers, names `call`. */
static int listed(const char *at, int call) {
    for (;;) {
        char *rest;
        long n = strtol(at, &rest, 10);
        if (rest == at) return 0;
        if (n == call) return 1;
        at = *rest == ',' ? rest + 1 : rest;
    }
}

/* Counts and logs a call. Returns 1 if this one has to fail. */
static int before(const char *what, const char *path) {
    const char *log = getenv("SANDYARD_TEST_CALLS"), *at = getenv("SANDYARD_TEST_STOP_AT");
    const char *error = getenv("SANDYARD_TEST_ERRNO");
    char line[4200];
    calls++;
    if (log) {
        snprintf(line, sizeof line, "%s %s\n", what, path + strlen(getenv("XDG_DATA_HOME")));
        put(log, O_APPEND, line);
    }
    if (at && error && listed(at, calls)) {
        errno = atoi(error);
        return 1;
    }
    return 0;
}

static void after(void) {
    const char *at = getenv("SANDYARD_TEST_STOP_AT");
    if (at && !getenv("SANDYARD_TEST_ERRNO") && listed(at, calls)) {
        kill(getpid(), SIGKILL);
    }
}

#define COUNTED(type, what, path, call)                                                            \
    do {                                                                                           \
        if (!ours(path)) return call;                                                              \
        if (before(what, path)) return -1;                                                         \
        type result = call;                                                                        \
        after();                                                                                   \
        return result;                                                                             \
    } while (0)

int fsync(int fd) {
    char path[4096];
    name_of(fd, path, sizeof path);
    COUNTED(int, "sync", path, REAL(fsync)(fd));
}

int fchmod(int fd, mode_t mode) {
    char path[4096];
    name_of(fd, path, sizeof path);
    COUNTED(int, "chmod", path, REAL(fchmod)(fd, mode));
}

ssize_t write(int fd, const void *bytes, size_t size) {
    char path[4096];
    name_of(fd, path, sizeof path);
    COUNTED(ssize_t, "write", path, REAL(write)(fd, bytes, size));
}

int unlink(const char *name) {
    char path[4096];
    real_path(name, path, sizeof path);
    COUNTED(int, "unlink", path, REAL(unlink)(name));
}

int mkdir(const char *name, mode_t mode) {
    char path[4096];
    real_path(name, path, sizeof path);
    COUNTED(int, "mkdir", path, REAL(mkdir)(name, mode));
}

/* The log names what the file is called from now on. */
int rename(const char *from, const char *to) {
    char path[4096];
    real_path(to, path, sizeof path);
    COUNTED(int, "rename", path, REAL(rename)(from, to));
}

int renameat2(int from_dir, const char *from, int to_dir, const char *to, unsigned int flags) {
    char path[4096];
    name_of(to_dir, path, sizeof path);
    size_t used = strlen(path);
    snprintf(path + used, sizeof path - used, "/%s", to);
    COUNTED(int, "rename", path, REAL(renameat2)(from_dir, from, to_dir, to, flags));
}

int open64(const char *name, int flags, ...) {
    char path[4096];
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list more;
        va_start(more, flags);
        mode = va_arg(more, mode_t);
        va_end(more);
    } else {
        return REAL(open64)(name, flags);
    }
    real_path(name, path, sizeof path);
    COUNTED(int, "create", path, REAL(open64)(name, flags, mode));
}

/* Hides systemd-creds. Looking at SANDYARD_TEST_SLOW_FOLDER takes until the file .go is there. */
int statx(int dir, const char *restrict name, int flags, unsigned int mask,
          struct statx *restrict out) {
    const char *slow = getenv("SANDYARD_TEST_SLOW_FOLDER");
    if (name && strcmp(name, "/usr/bin/systemd-creds") == 0) {
        errno = ENOENT;
        return -1;
    }
    if (name && slow && strcmp(name, slow) == 0) {
        char file[4200];
        snprintf(file, sizeof file, "%s.reached", slow);
        put(file, O_TRUNC, "");
        snprintf(file, sizeof file, "%s.go", slow);
        for (int i = 0; i < 1000 && access(file, F_OK) != 0; i++) usleep(10000);
    }
    return REAL(statx)(dir, name, flags, mask, out);
}

/* Standard input, perhaps under another number. */
static int is_input(int fd) {
    struct stat here, input;
    return fstat(fd, &here) == 0 && fstat(0, &input) == 0 && here.st_dev == input.st_dev &&
           here.st_ino == input.st_ino;
}

/* When the command begins to wait for the key: how often does it hold the upgrade guard? */
ssize_t read(int fd, void *bytes, size_t size) {
    static int done = 0;
    const char *log = getenv("SANDYARD_TEST_GUARD_COUNT");
    if (log && !done && is_input(fd)) {
        const char *guard = "/upgrade/lock";
        char path[4096], line[32];
        int held = 0;
        struct dirent *entry;
        DIR *all = opendir("/proc/self/fd");
        done = 1;
        while (all && (entry = readdir(all))) {
            name_of(atoi(entry->d_name), path, sizeof path);
            size_t used = strlen(path);
            held += used > strlen(guard) && strcmp(path + used - strlen(guard), guard) == 0;
        }
        if (all) closedir(all);
        snprintf(line, sizeof line, "%d\n", held);
        put(log, O_TRUNC, line);
    }
    return REAL(read)(fd, bytes, size);
}
