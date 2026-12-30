/* Freestanding syscall probe for 64-bit Arm (aarch64) and 32-bit Arm EABI (arm).
 *
 * Compiled with -O1 -nostdlib -static -ffreestanding -fno-stack-protector -fno-builtin so both
 * 64-bit and 32-bit binaries run on an Arm64 Ubuntu 24.04 kernel (with CONFIG_COMPAT=y and an
 * AArch32-capable CPU) without any 32-bit shared libraries inside or outside bubblewrap.
 *
 * Subcommands:
 *   probe info
 *   probe keys RING KEY NAME
 *   probe wall-sockets
 *   probe mounts
 *   probe unix-sockets STREAM_PATH SEQPACKET_PATH DGRAM_PATH
 */

#include <asm/unistd.h>

#if defined(__aarch64__)

_Static_assert(__NR_close == 57, "aarch64 close");
_Static_assert(__NR_read == 63, "aarch64 read");
_Static_assert(__NR_write == 64, "aarch64 write");
_Static_assert(__NR_exit_group == 94, "aarch64 exit_group");
_Static_assert(__NR_shmdt == 197, "aarch64 shmdt neighbour below socket");
_Static_assert(__NR_socket == 198, "aarch64 socket");
_Static_assert(__NR_socketpair == 199, "aarch64 socketpair");
_Static_assert(__NR_bind == 200, "aarch64 bind neighbour above socketpair");
_Static_assert(__NR_connect == 203, "aarch64 connect");
_Static_assert(__NR_sendto == 206, "aarch64 sendto");
_Static_assert(__NR_recvfrom == 207, "aarch64 recvfrom");
_Static_assert(__NR_mremap == 216, "aarch64 mremap neighbour below add_key");
_Static_assert(__NR_add_key == 217, "aarch64 add_key");
_Static_assert(__NR_request_key == 218, "aarch64 request_key");
_Static_assert(__NR_keyctl == 219, "aarch64 keyctl");
_Static_assert(__NR_clone == 220, "aarch64 clone neighbour above keyctl");

#define ARCH_NAME "aarch64"
#define WIDTH_BITS 64
#define HAS_UPPER_HALF 1
#define NR_CLOSE __NR_close
#define NR_WRITE __NR_write
#define NR_EXIT __NR_exit_group
#define NR_SOCKET __NR_socket
#define NR_SOCKETPAIR __NR_socketpair
#define NR_CONNECT __NR_connect
#define NR_SENDTO __NR_sendto
#define NR_RECVFROM __NR_recvfrom
#define NR_ADD_KEY __NR_add_key
#define NR_REQUEST_KEY __NR_request_key
#define NR_KEYCTL __NR_keyctl

__attribute__((noinline))
static long call6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

__asm__(".globl _start\n"
        "_start:\n"
        "  mov x0, sp\n"
        "  and x1, x0, #-16\n"
        "  mov sp, x1\n"
        "  bl run\n");

#elif defined(__arm__)

#ifdef __NR_socketcall
#error "unexpected __NR_socketcall in 32-bit Arm EABI"
#endif

_Static_assert(__NR_write == 4, "arm write");
_Static_assert(__NR_close == 6, "arm close");
_Static_assert(__NR_exit_group == 248, "arm exit_group");
_Static_assert(__NR_waitid == 280, "arm waitid neighbour below socket");
_Static_assert(__NR_socket == 281, "arm socket");
_Static_assert(__NR_bind == 282, "arm bind neighbour above socket");
_Static_assert(__NR_connect == 283, "arm connect");
_Static_assert(__NR_getpeername == 287, "arm getpeername neighbour below socketpair");
_Static_assert(__NR_socketpair == 288, "arm socketpair");
_Static_assert(__NR_send == 289, "arm send neighbour above socketpair");
_Static_assert(__NR_sendto == 290, "arm sendto");
_Static_assert(__NR_recvfrom == 292, "arm recvfrom");
_Static_assert(__NR_shmctl == 308, "arm shmctl neighbour below add_key");
_Static_assert(__NR_add_key == 309, "arm add_key");
_Static_assert(__NR_request_key == 310, "arm request_key");
_Static_assert(__NR_keyctl == 311, "arm keyctl");
_Static_assert(__NR_semtimedop == 312, "arm semtimedop neighbour above keyctl");

#define ARCH_NAME "arm"
#define WIDTH_BITS 32
#define NR_CLOSE __NR_close
#define NR_WRITE __NR_write
#define NR_EXIT __NR_exit_group
#define NR_SOCKET __NR_socket
#define NR_SOCKETPAIR __NR_socketpair
#define NR_CONNECT __NR_connect
#define NR_SENDTO __NR_sendto
#define NR_RECVFROM __NR_recvfrom
#define NR_ADD_KEY __NR_add_key
#define NR_REQUEST_KEY __NR_request_key
#define NR_KEYCTL __NR_keyctl

__attribute__((noinline, target("arm")))
static long call6(long n, long a, long b, long c, long d, long e, long f) {
    register long r7 __asm__("r7") = n;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    register long r5 __asm__("r5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(r0)
                     : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
                     : "memory");
    return r0;
}

__asm__(".arm\n"
        ".globl _start\n"
        ".type _start, %function\n"
        "_start:\n"
        "  mov r0, sp\n"
        "  bic r1, r0, #7\n"
        "  mov sp, r1\n"
        "  bl run\n");

#else
#error "probe.c targets aarch64 or 32-bit arm EABI only"
#endif

_Static_assert(__NR_pidfd_send_signal == 424, "common pidfd_send_signal");
_Static_assert(__NR_io_uring_setup == 425, "common io_uring_setup");
_Static_assert(__NR_io_uring_enter == 426, "common io_uring_enter");
_Static_assert(__NR_io_uring_register == 427, "common io_uring_register");
_Static_assert(__NR_open_tree == 428, "common open_tree");
_Static_assert(__NR_move_mount == 429, "common move_mount");
_Static_assert(__NR_fsopen == 430, "common fsopen");
_Static_assert(__NR_fsconfig == 431, "common fsconfig");
_Static_assert(__NR_fsmount == 432, "common fsmount");
_Static_assert(__NR_fspick == 433, "common fspick");
_Static_assert(__NR_pidfd_open == 434, "common pidfd_open");

#define NR_IO_URING_SETUP 425
#define NR_OPEN_TREE 428
#define NR_FSOPEN 430
#define NR_FSPICK 433
#define NR_OPEN_TREE_ATTR 467

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_NETLINK 16
#define AF_ALG 38
#define AF_VSOCK 40

#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define SOCK_SEQPACKET 5
#define SOCK_CLOEXEC 02000000
#define SOCK_NONBLOCK 00004000

#define AT_FDCWD (-100)
#define OPEN_TREE_CLONE 1
#define AT_RECURSIVE 0x8000
#define KEY_SPEC_SESSION_KEYRING (-3)

struct sun_addr {
    unsigned short sun_family;
    char sun_path[108];
};

static long str_len(const char *s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}

static int str_eq(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static void zero_bytes(char *p, long n) {
    for (long i = 0; i < n; i++) p[i] = 0;
}

static void say(const char *text) {
    call6(NR_WRITE, 1, (long)text, str_len(text), 0, 0, 0);
}

#ifdef __arm__
static unsigned long divmod10(unsigned long n, unsigned long *rem) {
    unsigned long q = 0, r = 0;
    for (int i = 31; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1UL);
        if (r >= 10) {
            r -= 10;
            q |= 1UL << i;
        }
    }
    *rem = r;
    return q;
}
#endif

static void say_kv(const char *key, long n) {
    char buf[32];
    char *at = buf + sizeof(buf);
    unsigned long rest = n < 0 ? -(unsigned long)n : (unsigned long)n;
    *--at = 0;
    *--at = '\n';
#ifdef __arm__
    do {
        unsigned long rem;
        rest = divmod10(rest, &rem);
        *--at = (char)('0' + rem);
    } while (rest);
#else
    do {
        *--at = (char)('0' + (rest % 10));
        rest /= 10;
    } while (rest);
#endif
    if (n < 0) *--at = '-';
    *--at = ' ';
    say(key);
    say(at);
}

static void say_str(const char *key, const char *val) {
    say(key);
    say(" ");
    say(val);
    say("\n");
}

static long parse_long(const char *s) {
    long neg = 0;
    long n = 0;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        n = n * 10 + (*s - '0');
        s++;
    }
    return neg ? -n : n;
}

static long close_if_fd(long r) {
    if (r >= 0) {
        call6(NR_CLOSE, r, 0, 0, 0, 0, 0);
        return 0;
    }
    return r;
}

static void emit_sock_neighbours(void) {
#if defined(__aarch64__)
    say_kv("n_sock_lo", call6(__NR_shmdt, 0, 0, 0, 0, 0, 0));
    say_kv("n_sock_hi", call6(__NR_bind, -1, 0, 0, 0, 0, 0));
#elif defined(__arm__)
    static char cache_buf[16];
    say_kv("n_sock_lo", call6(__NR_waitid, 99, 0, 0, 0, 0, 0));
    say_kv("n_sock_hi", call6(__NR_bind, -1, 0, 0, 0, 0, 0));
    say_kv("n_pair_lo", call6(__NR_getpeername, -1, 0, 0, 0, 0, 0));
    say_kv("n_pair_hi", call6(__NR_send, -1, 0, 0, 0, 0, 0));
    /* Private 32-bit Arm syscall __ARM_NR_cacheflush (0xF0002): must stay allowed. */
    say_kv("n_arm_cacheflush",
           call6(0xF0002, (long)cache_buf, (long)(cache_buf + sizeof(cache_buf)), 0, 0, 0, 0));
#endif
}

static void cmd_info(void) {
    say_str("arch", ARCH_NAME);
    say_kv("bits", WIDTH_BITS);
    say_kv("ptr_size", (long)sizeof(void *));
    say_kv("nr_socket", NR_SOCKET);
    say_kv("nr_socketpair", NR_SOCKETPAIR);
    say_kv("nr_add_key", NR_ADD_KEY);
    say_kv("nr_request_key", NR_REQUEST_KEY);
    say_kv("nr_keyctl", NR_KEYCTL);
}

static void cmd_keys(long ring, long key, const char *name_arg) {
    static char content[32];
    static char key_name[96];
    static const char user_type[] = "user";
    static const char changed[] = "changed";

    zero_bytes(content, sizeof(content));
    zero_bytes(key_name, sizeof(key_name));
    for (int i = 0; i < 95 && name_arg[i]; i++) key_name[i] = name_arg[i];

    say_kv("join", call6(NR_KEYCTL, 1, 0, 0, 0, 0, 0));
    say_kv("link", call6(NR_KEYCTL, 8, ring, KEY_SPEC_SESSION_KEYRING, 0, 0, 0));
    say_kv("find", call6(NR_KEYCTL, 10, ring, (long)user_type, (long)key_name, 0, 0));
    say_kv("request", call6(NR_REQUEST_KEY, (long)user_type, (long)key_name, 0, 0, 0, 0));
    long read_n = call6(NR_KEYCTL, 11, key, (long)content, sizeof(content) - 1, 0, 0);
    say_kv("read", read_n);
    if (read_n > 0 && read_n < (long)sizeof(content)) {
        content[read_n] = 0;
        say_str("read_text", content);
    } else {
        say_str("read_text", "");
    }
    say_kv("update", call6(NR_KEYCTL, 2, key, (long)changed, 7, 0, 0));
    say_kv("add", call6(NR_ADD_KEY, (long)user_type, (long)key_name, (long)changed, 7, ring, 0));

#if defined(__aarch64__)
    say_kv("n_key_lo", call6(__NR_mremap, 0, 0, 0, 0, 0, 0));
    /* CLONE_FS (0x200) | CLONE_NEWNS (0x20000) is always EINVAL in kernel/fork.c without cloning. */
    say_kv("n_key_hi", call6(__NR_clone, 0x00020200, 0, 0, 0, 0, 0));
#elif defined(__arm__)
    say_kv("n_key_lo", call6(__NR_shmctl, -1, 0, 0, 0, 0, 0));
    say_kv("n_key_hi", call6(__NR_semtimedop, -1, 0, 0, 0, 0, 0));
#endif
}

static long try_socket(long family, long type) {
    return close_if_fd(call6(NR_SOCKET, family, type, 0, 0, 0, 0));
}

static long try_pair(long family, long type) {
    static int sv[2];
    sv[0] = -1;
    sv[1] = -1;
    long r = call6(NR_SOCKETPAIR, family, type, 0, (long)sv, 0, 0);
    if (r == 0) {
        call6(NR_CLOSE, sv[0], 0, 0, 0, 0, 0);
        call6(NR_CLOSE, sv[1], 0, 0, 0, 0, 0);
    }
    return r;
}

static void cmd_wall_sockets(void) {
    static char ring_params[128];
    zero_bytes(ring_params, sizeof(ring_params));

    say_kv("sock_unix_stream", try_socket(AF_UNIX, SOCK_STREAM));
    say_kv("sock_inet_stream", try_socket(AF_INET, SOCK_STREAM));
    say_kv("sock_inet6_stream", try_socket(AF_INET6, SOCK_STREAM));
    say_kv("pair_unix_stream", try_pair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC));
    say_kv("pair_unix_seqpacket", try_pair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK));
    say_kv("pair_unix_dgram", try_pair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC));
    say_kv("pair_unix_raw", try_pair(AF_UNIX, SOCK_RAW));

    say_kv("sock_vsock", try_socket(AF_VSOCK, SOCK_STREAM));
    say_kv("sock_alg", try_socket(AF_ALG, SOCK_SEQPACKET));
    say_kv("sock_netlink", try_socket(AF_NETLINK, SOCK_RAW));
    say_kv("pair_vsock", try_pair(AF_VSOCK, SOCK_STREAM));
    say_kv("pair_alg", try_pair(AF_ALG, SOCK_SEQPACKET));
    say_kv("pair_netlink", try_pair(AF_NETLINK, SOCK_RAW));

#ifdef HAS_UPPER_HALF
    say_kv("sock_vsock_upper", try_socket(AF_VSOCK | (1L << 32), SOCK_STREAM));
    say_kv("sock_alg_upper", try_socket(AF_ALG | (1L << 32), SOCK_SEQPACKET));
    say_kv("sock_netlink_upper", try_socket(AF_NETLINK | (1L << 32), SOCK_RAW));
#endif

    say_kv("io_uring_setup",
           close_if_fd(call6(NR_IO_URING_SETUP, 1, (long)ring_params, 0, 0, 0, 0)));

    say_kv("n_424", call6(__NR_pidfd_send_signal, -1, 0, 0, 0, 0, 0));
    say_kv("n_426", call6(__NR_io_uring_enter, -1, 0, 0, 0, 0, 0));
    say_kv("n_427", call6(__NR_io_uring_register, -1, 0, 0, 0, 0, 0));
    emit_sock_neighbours();
}

static void cmd_mounts(void) {
    static const char dot[] = ".";
    static const char slash[] = "/";
    static const char tmpfs[] = "tmpfs";
    static const char empty[] = "";

    say_kv("open_tree_plain",
           close_if_fd(call6(NR_OPEN_TREE, AT_FDCWD, (long)dot, 0, 0, 0, 0)));
    say_kv("open_tree_clone",
           close_if_fd(call6(NR_OPEN_TREE, AT_FDCWD, (long)slash,
                             OPEN_TREE_CLONE | AT_RECURSIVE, 0, 0, 0)));
    say_kv("fsopen", close_if_fd(call6(NR_FSOPEN, (long)tmpfs, 0, 0, 0, 0, 0)));
    say_kv("fspick", close_if_fd(call6(NR_FSPICK, AT_FDCWD, (long)slash, 0, 0, 0, 0)));
    say_kv("open_tree_attr",
           close_if_fd(call6(NR_OPEN_TREE_ATTR, AT_FDCWD, (long)slash,
                             OPEN_TREE_CLONE | AT_RECURSIVE, 0, 0, 0)));

    say_kv("n_429", call6(__NR_move_mount, -1, (long)empty, -1, (long)empty, 0xffff, 0));
    say_kv("n_431", call6(__NR_fsconfig, -1, 0, 0, 0, 0, 0));
    say_kv("n_432", call6(__NR_fsmount, -1, 0, 0, 0, 0, 0));
    say_kv("n_434", call6(__NR_pidfd_open, 0, 0xffff, 0, 0, 0, 0));
}

static long fill_sun(struct sun_addr *sa, const char *path) {
    zero_bytes((char *)sa, sizeof(*sa));
    sa->sun_family = AF_UNIX;
    long n = 0;
    while (n < 107 && path[n]) {
        sa->sun_path[n] = path[n];
        n++;
    }
    return 2 + n + 1;
}

static long unix_connect_send(long kind, const char *path) {
    static struct sun_addr sa;
    static const char payload[1] = {'x'};
    long fd = call6(NR_SOCKET, AF_UNIX, kind, 0, 0, 0, 0);
    if (fd < 0) return fd;
    long alen = fill_sun(&sa, path);
    long cr = call6(NR_CONNECT, fd, (long)&sa, alen, 0, 0, 0);
    if (cr < 0) {
        call6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
        return cr;
    }
    long sr = call6(NR_SENDTO, fd, (long)payload, 1, 0, 0, 0);
    call6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
    return sr == 1 ? 0 : (sr < 0 ? sr : -5);
}

static long unix_pair_check(long kind, const char *path, int try_sendto_path) {
    static int sv[2];
    static struct sun_addr sa;
    static const char msg_pair[1] = {'y'};
    static const char msg_ext[1] = {'x'};
    static char recv_buf[2];
    sv[0] = -1;
    sv[1] = -1;
    long pr = call6(NR_SOCKETPAIR, AF_UNIX, kind, 0, (long)sv, 0, 0);
    if (pr < 0) return pr;

    /* Verify connected pair communication works. */
    long sr = call6(NR_SENDTO, sv[0], (long)msg_pair, 1, 0, 0, 0);
    long rr = call6(NR_RECVFROM, sv[1], (long)recv_buf, 1, 0, 0, 0);
    if (sr != 1 || rr != 1 || recv_buf[0] != 'y') {
        call6(NR_CLOSE, sv[0], 0, 0, 0, 0, 0);
        call6(NR_CLOSE, sv[1], 0, 0, 0, 0, 0);
        return -5;
    }

    long ext = 0;
    if (try_sendto_path) {
        long alen = fill_sun(&sa, path);
        long sent = call6(NR_SENDTO, sv[0], (long)msg_ext, 1, 0, (long)&sa, alen);
        ext = sent == 1 ? 0 : (sent < 0 ? sent : -5);
    }

    call6(NR_CLOSE, sv[0], 0, 0, 0, 0, 0);
    call6(NR_CLOSE, sv[1], 0, 0, 0, 0, 0);
    return ext;
}

static void cmd_unix_sockets(const char *stream_p, const char *seq_p, const char *dgram_p) {
    say_kv("unix_stream", unix_connect_send(SOCK_STREAM, stream_p));
    say_kv("unix_seqpacket", unix_connect_send(SOCK_SEQPACKET, seq_p));
    say_kv("unix_dgram", unix_connect_send(SOCK_DGRAM, dgram_p));
    say_kv("unix_raw", unix_connect_send(SOCK_RAW, dgram_p));

    say_kv("pair_unix_stream", unix_pair_check(SOCK_STREAM | SOCK_CLOEXEC, stream_p, 0));
    say_kv("pair_unix_seqpacket", unix_pair_check(SOCK_SEQPACKET | SOCK_NONBLOCK, seq_p, 0));
    say_kv("pair_unix_dgram", unix_pair_check(SOCK_DGRAM | SOCK_CLOEXEC, dgram_p, 1));
    say_kv("pair_unix_raw", unix_pair_check(SOCK_RAW, dgram_p, 1));

    say_kv("sock_inet_stream", try_socket(AF_INET, SOCK_STREAM));
    say_kv("sock_inet6_stream", try_socket(AF_INET6, SOCK_STREAM));
    emit_sock_neighbours();
}

__attribute__((used)) void run(long *stack) {
    long argc = stack[0];
    char **argv = (char **)(stack + 1);
    if (argc < 2) {
        call6(NR_EXIT, 2, 0, 0, 0, 0, 0);
    }
    const char *cmd = argv[1];
    if (str_eq(cmd, "info") && argc == 2) {
        cmd_info();
        call6(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }
    if (str_eq(cmd, "keys") && argc == 5) {
        cmd_keys(parse_long(argv[2]), parse_long(argv[3]), argv[4]);
        call6(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }
    if (str_eq(cmd, "wall-sockets") && argc == 2) {
        cmd_wall_sockets();
        call6(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }
    if (str_eq(cmd, "mounts") && argc == 2) {
        cmd_mounts();
        call6(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }
    if (str_eq(cmd, "unix-sockets") && argc == 5) {
        cmd_unix_sockets(argv[2], argv[3], argv[4]);
        call6(NR_EXIT, 0, 0, 0, 0, 0, 0);
    }
    call6(NR_EXIT, 2, 0, 0, 0, 0, 0);
}
