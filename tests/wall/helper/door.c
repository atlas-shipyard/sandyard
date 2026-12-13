/*
 * Test-only outer-wall helper for tests that run commands directly behind
 * Bubblewrap without Sandyard's production helper. Never installed for a user.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if ((x) < 0) { perror(#x); exit(1); } } while (0)

static void map(const char *path, const char *format, unsigned id) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) { perror(path); exit(1); }
    CHECK(dprintf(fd, format, id, id));
    CHECK(close(fd));
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    int channel = atoi(argv[1]);
    unsigned uid = getuid(), gid = getgid();
    if (!getenv("HOST_CONTROL")) {
        CHECK(unshare(CLONE_NEWUSER | CLONE_NEWNET));
        map("/proc/self/setgroups", "deny\n", 0);
        map("/proc/self/uid_map", "%u %u 1\n", uid);
        map("/proc/self/gid_map", "%u %u 1\n", gid);
        int ctl = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(ctl);
        struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
        CHECK(ioctl(ctl, SIOCSIFFLAGS, &lo));
        close(ctl);
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd);
    struct sockaddr_in addr = {.sin_family = AF_INET,
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(fd, (void *)&addr, sizeof addr));
    CHECK(listen(fd, 8));
    socklen_t size = sizeof addr;
    CHECK(getsockname(fd, (void *)&addr, &size));
    char port[32];
    snprintf(port, sizeof port, "127.0.0.1:%u", ntohs(addr.sin_port));
    char buf[CMSG_SPACE(sizeof fd)] = {0};
    struct iovec data = {"L", 1};
    struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1,
                         .msg_control = buf, .msg_controllen = sizeof buf};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof fd);
    __builtin_memcpy(CMSG_DATA(c), &fd, sizeof fd);
    CHECK(sendmsg(channel, &msg, 0));
    close(fd);
    char ack;
    if (read(channel, &ack, 1) != 1 || ack != 'Y') return 3;
    CHECK(close(channel));
    if (atoi(argv[2]) < 3 || atoi(argv[2]) >= argc) return 4;
    argv[atoi(argv[2])] = port;
    argv[2] = "bwrap";
    execve("/usr/bin/bwrap", argv + 2, (char *[]){NULL});
    perror("bwrap");
    return 1;
}
