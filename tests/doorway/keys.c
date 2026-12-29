/* Tries every way to a key of the owner and prints what the kernel answers: a number from 0 up,
 * or the error as a negative number. It uses no library, so that the same file can be built in
 * four ways: as it is, with -m32 as a 32-bit program, with -DX32 for the numbers of x32, and with
 * -DINT80 as a 64-bit program that makes the calls of a 32-bit one.
 *
 * keys RING KEY NAME: the numbers of the owner's keyring and of the planted key in it.
 * keys FAMILY TYPE: makes sockets of this kind and a ring of io_uring instead, and prints 0 for
 * one that was made. */

#if defined(__i386__) || defined(INT80)
static long old_call(long n, long a, long b, long c, long d, long e) {
    int answer;
    __asm__ volatile("int $0x80" : "=a"(answer)
        : "a"(n), "b"(a), "c"(b), "d"(c), "S"(d), "D"(e) : "memory");
    return answer;
}
#endif

#ifdef __i386__
#define call old_call
#define WRITE 4
#define EXIT 1
__asm__(".globl _start\n_start: mov %esp, %eax\nand $-16, %esp\nsub $12, %esp\npush %eax\ncall run");
#else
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
#endif

#if defined(__i386__) || defined(INT80)
#define key_call old_call
#define FIRST 286
#define SOCKET 359
#define PAIR 360
#define SOCKETCALL 102
#else
#define key_call call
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

/* The same number in all three lists of calls. */
#define RING (FIRST - FIRST % 0x40000000 + 425)

#define ADD_KEY FIRST
#define REQUEST_KEY (FIRST + 1)
#define KEYCTL (FIRST + 2)
#define SESSION -3

static void say(const char *text) {
    long size = 0;
    while (text[size]) size++;
    call(WRITE, 1, (long)text, size, 0, 0);
}

static void answer(const char *what, long n) {
    char text[24], *at = text + sizeof text;
    unsigned long rest = n < 0 ? -n : n;
    *--at = 0;
    *--at = '\n';
    do *--at = '0' + rest % 10; while (rest /= 10);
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
#else
    /* The kernel ignores the upper half of the family. */
    made("upper half", key_call(SOCKET, family | 1L << 32, type, 0, 0, 0));
#endif
    made("ring", key_call(RING, 1, (long)settings, 0, 0, 0));
}

__attribute__((used)) void run(long *stack) {
    /* Not on the stack, which lies too high for the calls of a 32-bit program. */
    static char content[32], name_of_key[64];
    char **words = (char **)(stack + 1);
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
