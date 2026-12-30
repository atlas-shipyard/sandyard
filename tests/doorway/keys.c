/* Tries every way to a key of the owner and prints what the kernel answers: a number from 0 up,
 * or the error as a negative number. It uses no library, so that the same file can be built on
 * x86-64 (plain, -m32, -DX32, -DINT80), on 64-bit Arm, and on 32-bit Arm EABI.
 *
 * keys RING KEY NAME: the numbers of the owner's keyring and of the planted key in it.
 * keys FAMILY TYPE: makes sockets of this kind and a ring of io_uring instead, and prints 0 for
 * one that was made.
 * keys userns|plain: tries the four mount calls (open_tree, fsopen, fspick, open_tree_attr) and
 * three allowed neighbours, printing 0 for a made descriptor or the negative errno. */

#if defined(__i386__) || defined(INT80)
static long old_call(long n, long a, long b, long c, long d, long e) {
    int answer;
    __asm__ volatile("int $0x80" : "=a"(answer)
        : "a"(n), "b"(a), "c"(b), "d"(c), "S"(d), "D"(e) : "memory");
    return answer;
}
#endif

#if defined(__i386__)
#define call old_call
#define WRITE 4
#define EXIT 1
__asm__(".globl _start\n_start: mov %esp, %eax\nand $-16, %esp\nsub $12, %esp\npush %eax\ncall run");
#define key_call old_call
#define FIRST 286
#define SOCKET 359
#define PAIR 360
#define SOCKETCALL 102
#elif defined(__x86_64__)
#define WRITE 1
#define EXIT 60
static long call(long n, long a, long b, long c, long d, long e) {
    long answer;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    __asm__ volatile("syscall" : "=a"(answer)
        : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    return answer;
}
__asm__(".globl _start\n_start: mov %rsp, %rdi\nand $-16, %rsp\ncall run");
#ifdef INT80
#define key_call old_call
#define FIRST 286
#define SOCKET 359
#define PAIR 360
#define SOCKETCALL 102
#else
#define key_call call
#define HAS_UPPER_HALF 1
#ifdef X32
#define FIRST (0x40000000 + 248)
#define SOCKET (0x40000000 + 41)
#define PAIR (0x40000000 + 53)
#else
#define FIRST 248
#define SOCKET 41
#define PAIR 53
#endif
#endif
#elif defined(__aarch64__)
#define WRITE 64
#define EXIT 93
static long call(long n, long a, long b, long c, long d, long e) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
        : "memory");
    return x0;
}
__asm__(".globl _start\n_start: mov x0, sp\nand x1, x0, #-16\nmov sp, x1\nbl run");
#define key_call call
#define HAS_UPPER_HALF 1
#define FIRST 217
#define SOCKET 198
#define PAIR 199
#elif defined(__arm__)
#define WRITE 4
#define EXIT 1
__attribute__((target("arm")))
static long call(long n, long a, long b, long c, long d, long e) {
    register long r7 __asm__("r7") = n;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    __asm__ volatile("svc #0"
        : "+r"(r0)
        : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4)
        : "memory");
    return r0;
}
__asm__(".arm\n.globl _start\n.type _start, %function\n"
        "_start: mov r0, sp\nbic r1, r0, #7\nmov sp, r1\nbl run");
#define key_call call
#define FIRST 309
#define SOCKET 281
#define PAIR 288
#else
#error "unsupported processor"
#endif

/* The same numbers in all lists of calls (with the x32 bit added for x32). */
#define BASE (FIRST - FIRST % 0x40000000)
#define RING (BASE + 425)
#define OPEN_TREE (BASE + 428)
#define MOVE_MOUNT (BASE + 429)
#define FSOPEN (BASE + 430)
#define FSMOUNT (BASE + 432)
#define FSPICK (BASE + 433)
#define PIDFD_OPEN (BASE + 434)
#define OPEN_TREE_ATTR (BASE + 467)

#define ADD_KEY FIRST
#define REQUEST_KEY (FIRST + 1)
#define KEYCTL (FIRST + 2)
#define SESSION -3

static void say(const char *text) {
    long size = 0;
    while (text[size]) size++;
    call(WRITE, 1, (long)text, size, 0, 0);
}

#ifdef __arm__
/* Avoids __aeabi_uidivmod when linking with -nostdlib on 32-bit Arm without hardware division. */
static unsigned long divmod10(unsigned long n, unsigned long *rem) {
    unsigned long q = 0, r = 0;
    for (int i = 31; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= 10) {
            r -= 10;
            q |= 1UL << i;
        }
    }
    *rem = r;
    return q;
}
#endif

static void answer(const char *what, long n) {
    char text[24], *at = text + sizeof text;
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
    do *--at = '0' + rest % 10; while (rest /= 10);
#endif
    if (n < 0) *--at = '-';
    *--at = ' ';
    say(what);
    say(at);
}

static long number(const char *text) {
    long n = 0;
    while (*text) n = n * 10 + *text++ - '0';
    return n;
}

static void made(const char *what, long n) {
    answer(what, n < 0 ? n : 0);
}

static void sockets(long family, long type) {
    /* Not on the stack, for the same reason as below. */
    static int ends[2], settings[30];
#ifdef SOCKETCALL
    static int words[3];
#endif
    made("socket", key_call(SOCKET, family, type, 0, 0, 0));
    made("pair", key_call(PAIR, family, type, 0, (long)ends, 0));
#ifdef SOCKETCALL
    words[0] = family;
    words[1] = type;
    made("socketcall", key_call(SOCKETCALL, 1, (long)words, 0, 0, 0));
#elif defined(HAS_UPPER_HALF)
    /* The kernel ignores the upper half of the family. */
    made("upper half", key_call(SOCKET, family | 1L << 32, type, 0, 0, 0));
#endif
    made("ring", key_call(RING, 1, (long)settings, 0, 0, 0));
}

static void mounts(const char *mode) {
    static const char slash[] = "/";
    static const char dot[] = ".";
    static const char tmpfs[] = "tmpfs";
    static const char empty[] = "";
    long path = (long)(mode[0] == 'u' ? slash : dot);
    long flags = mode[0] == 'u' ? (1 | 0x8000) : 0; /* OPEN_TREE_CLONE | AT_RECURSIVE */
    made("open_tree", key_call(OPEN_TREE, -100, path, flags, 0, 0));
    made("fsopen", key_call(FSOPEN, (long)tmpfs, 0, 0, 0, 0));
    made("fspick", key_call(FSPICK, -100, (long)slash, 0, 0, 0));
    made("open_tree_attr", key_call(OPEN_TREE_ATTR, -100, path, flags, 0, 0));
    made("n_429", key_call(MOVE_MOUNT, -1, (long)empty, -1, (long)empty, 0xffff));
    made("n_432", key_call(FSMOUNT, -1, 0, 0, 0, 0));
    made("n_434", key_call(PIDFD_OPEN, 0, 0xffff, 0, 0, 0));
}

__attribute__((used)) void run(long *stack) {
    /* Not on the stack, which lies too high for the calls of a 32-bit program. */
    static char content[32], name_of_key[64];
    char **words = (char **)(stack + 1);
    if (stack[0] == 2) {
        mounts(words[1]);
        call(EXIT, 0, 0, 0, 0, 0);
    }
    if (stack[0] == 3) {
        sockets(number(words[1]), number(words[2]));
        call(EXIT, 0, 0, 0, 0, 0);
    }
    if (stack[0] != 4) call(EXIT, 2, 0, 0, 0, 0);
    for (int i = 0; i < 63 && words[3][i]; i++) name_of_key[i] = words[3][i];
    long ring = number(words[1]), key = number(words[2]), name = (long)name_of_key;
    long user = (long)"user", changed = (long)"changed";

    /* A new keyring for this process alone, so that nothing is linked into the owner's. */
    answer("join", key_call(KEYCTL, 1, 0, 0, 0, 0));
    answer("link", key_call(KEYCTL, 8, ring, SESSION, 0, 0));
    answer("find", key_call(KEYCTL, 10, ring, user, name, 0));
    answer("request", key_call(REQUEST_KEY, user, name, 0, 0, 0));
    answer("read", key_call(KEYCTL, 11, key, (long)content, sizeof content - 1, 0));
    say(content);
    say("\n");
    answer("update", key_call(KEYCTL, 2, key, changed, 7, 0));
    /* The same name in the same keyring changes the planted key and makes no other. */
    answer("add", key_call(ADD_KEY, user, name, changed, 7, ring));
    call(EXIT, 0, 0, 0, 0, 0);
}
