#define _GNU_SOURCE
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <getopt.h>
#include <stdint.h>

#define DEFAULT_IFACE  "wg1"
#define DEFAULT_FWMARK 0x4604d76dU
#define TABLE_ID    100
#define RULE_PREF   30000
#define DNS_ADDR    "1.1.1.1"
#define DNS_ADDR6   "2606:4700:4700::1111"
#define NFT_TABLE   "wgrun"
#define CGROUP_PATH "/sys/fs/cgroup/wgrun"
#define SOCK_PATH   "/run/wgrun.sock"
#define BPF_OBJ     "/usr/local/lib/wgrun/sockmark.bpf.o"

static const char *iface = DEFAULT_IFACE;
static uint32_t fwmark = DEFAULT_FWMARK;
static volatile sig_atomic_t stop_flag;
static struct bpf_object *obj;
static int prog_fd = -1;
static int cg_fd = -1;
static int listen_fd = -1;

static void on_signal(int sig) { (void)sig; stop_flag = 1; }

static int run(const char *fmt, ...)
{
    char cmd[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

static void run_ignore(const char *fmt, ...)
{
    char cmd[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    if (system(cmd) == -1) { /* ignore */ }
}

static int iface_is_up(void)
{
    int idx = if_nametoindex(iface);
    if (idx <= 0) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    int up = (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) && (ifr.ifr_flags & IFF_UP);
    close(fd);
    return up;
}

static int wait_iface(void)
{
    for (;;) {
        if (stop_flag) return -1;
        if (iface_is_up()) return 0;
        sleep(1);
    }
}

static int setup_cgroup(void)
{
    /* 如果 cgroup 为空，先删掉，保证旧的 BPF 程序随 cgroup 销毁 */
    if (rmdir(CGROUP_PATH) == 0)
        fprintf(stderr, "wgrun-daemon: removed stale cgroup %s\n", CGROUP_PATH);
    if (mkdir(CGROUP_PATH, 0755) < 0 && errno != EEXIST) {
        fprintf(stderr, "wgrun-daemon: mkdir %s: %s\n", CGROUP_PATH, strerror(errno));
        return -1;
    }
    return 0;
}

static int setup_bpf(void)
{
    obj = bpf_object__open_file(BPF_OBJ, NULL);
    if (libbpf_get_error(obj)) {
        fprintf(stderr, "wgrun-daemon: open bpf object failed\n");
        obj = NULL;
        return -1;
    }
    /* fwmark is the only variable in sockmark.bpf.c's .rodata. */
    struct bpf_map *rodata = bpf_object__find_map_by_name(obj, ".rodata");
    if (!rodata || bpf_map__set_initial_value(rodata, &fwmark, sizeof(fwmark))) {
        fprintf(stderr, "wgrun-daemon: cannot set fwmark; check %s version\n", BPF_OBJ);
        return -1;
    }
    if (bpf_object__load(obj)) {
        fprintf(stderr, "wgrun-daemon: load bpf object failed\n");
        return -1;
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "set_mark");
    if (!prog) {
        fprintf(stderr, "wgrun-daemon: bpf program set_mark not found\n");
        return -1;
    }
    prog_fd = bpf_program__fd(prog);
    cg_fd = open(CGROUP_PATH, O_RDONLY | O_DIRECTORY);
    if (cg_fd < 0) {
        fprintf(stderr, "wgrun-daemon: open cgroup: %s\n", strerror(errno));
        return -1;
    }
    if (bpf_prog_attach(prog_fd, cg_fd, BPF_CGROUP_INET_SOCK_CREATE, BPF_F_ALLOW_MULTI)) {
        fprintf(stderr, "wgrun-daemon: bpf_prog_attach: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

static void del_rules(void)
{
    run_ignore("ip rule del pref %d 2>/dev/null", RULE_PREF);
    run_ignore("ip rule del pref 29001 2>/dev/null");
    run_ignore("ip rule del pref 29002 2>/dev/null");
    run_ignore("ip rule del pref 29003 2>/dev/null");
    run_ignore("ip -6 rule del pref %d 2>/dev/null", RULE_PREF);
    run_ignore("ip -6 rule del pref 29001 2>/dev/null");
    run_ignore("ip -6 rule del pref 29002 2>/dev/null");
}

static void del_dns(void)
{
    run_ignore("nft delete table inet %s 2>/dev/null", NFT_TABLE);
}

/* 固定 DNS：wgrun 进程的所有 DNS 查询（v4/v6）都被 DNAT 到 DNS_ADDR/DNS_ADDR6（走隧道出口） */
static int setup_dns(void)
{
    del_dns();
    FILE *p = popen("nft -f -", "w");
    if (!p) {
        fprintf(stderr, "wgrun-daemon: popen nft: %s\n", strerror(errno));
        return -1;
    }
    fprintf(p,
            "table inet %s {\n"
            "    chain dns_out {\n"
            "        type nat hook output priority -100; policy accept;\n"
            "        meta mark 0x%x meta nfproto ipv4 udp dport 53 dnat ip to %s:53\n"
            "        meta mark 0x%x meta nfproto ipv4 tcp dport 53 dnat ip to %s:53\n"
            "        meta mark 0x%x meta nfproto ipv6 udp dport 53 dnat ip6 to [%s]:53\n"
            "        meta mark 0x%x meta nfproto ipv6 tcp dport 53 dnat ip6 to [%s]:53\n"
            "    }\n"
            "}\n",
            NFT_TABLE, fwmark, DNS_ADDR, fwmark, DNS_ADDR,
            fwmark, DNS_ADDR6, fwmark, DNS_ADDR6);
    int rc = pclose(p);
    if (rc == -1 || !WIFEXITED(rc) || WEXITSTATUS(rc) != 0) {
        fprintf(stderr, "wgrun-daemon: failed to load nft dns rules\n");
        return -1;
    }
    return 0;
}

static int setup_routes(void)
{
    del_rules();
    if (run("ip route replace default dev %s table %d", iface, TABLE_ID) != 0) {
        fprintf(stderr, "wgrun-daemon: failed to set ipv4 default route\n");
        return -1;
    }
    /* IPv6 也走隧道，需配置 ::/0 */
    if (run("ip -6 route replace default dev %s table %d", iface, TABLE_ID) != 0) {
        fprintf(stderr, "wgrun-daemon: failed to set ipv6 default route\n");
        return -1;
    }
    /* 私有地址/本地网段仍走 main，不送进隧道 */
    run_ignore("ip rule add to 10.0.0.0/8 lookup main pref 29001 2>/dev/null");
    run_ignore("ip rule add to 172.16.0.0/12 lookup main pref 29002 2>/dev/null");
    run_ignore("ip rule add to 192.168.0.0/16 lookup main pref 29003 2>/dev/null");

    if (run("ip rule add fwmark 0x%x lookup %d pref %d", fwmark, TABLE_ID, RULE_PREF) != 0) {
        fprintf(stderr, "wgrun-daemon: failed to add ipv4 fwmark rule\n");
        return -1;
    }
    if (run("ip -6 rule add fwmark 0x%x lookup %d pref %d", fwmark, TABLE_ID, RULE_PREF) != 0) {
        fprintf(stderr, "wgrun-daemon: failed to add ipv6 fwmark rule\n");
        return -1;
    }
    return 0;
}

static int setup_socket(void)
{
    unlink(SOCK_PATH);
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "wgrun-daemon: socket: %s\n", strerror(errno));
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "wgrun-daemon: bind %s: %s\n", SOCK_PATH, strerror(errno));
        return -1;
    }
    chmod(SOCK_PATH, 0666);
    if (listen(listen_fd, 64) < 0) {
        fprintf(stderr, "wgrun-daemon: listen: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

static void handle_client(void)
{
    int cfd = accept(listen_fd, NULL, NULL);
    if (cfd < 0) return;

    char reply[256];
    struct ucred uc;
    socklen_t len = sizeof(uc);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &uc, &len) < 0) {
        snprintf(reply, sizeof(reply), "ERR peercred: %s\n", strerror(errno));
    } else {
        char path[256];
        snprintf(path, sizeof(path), "%s/cgroup.procs", CGROUP_PATH);
        int wfd = open(path, O_WRONLY);
        if (wfd < 0) {
            snprintf(reply, sizeof(reply), "ERR open %s: %s\n", path, strerror(errno));
        } else {
            char buf[32];
            int n = snprintf(buf, sizeof(buf), "%d\n", uc.pid);
            ssize_t w = write(wfd, buf, n);
            int e = errno;
            close(wfd);
            if (w == n)
                snprintf(reply, sizeof(reply), "OK\n");
            else
                snprintf(reply, sizeof(reply), "ERR write cgroup.procs: %s\n", strerror(e));
        }
    }
    if (write(cfd, reply, strlen(reply)) < 0) { /* ignore */ }
    close(cfd);
}

static void cleanup(void)
{
    if (listen_fd >= 0) {
        close(listen_fd);
        listen_fd = -1;
    }
    unlink(SOCK_PATH);
    if (prog_fd >= 0 && cg_fd >= 0)
        bpf_prog_detach2(prog_fd, cg_fd, BPF_CGROUP_INET_SOCK_CREATE);
    if (cg_fd >= 0) { close(cg_fd); cg_fd = -1; }
    if (obj) { bpf_object__close(obj); obj = NULL; prog_fd = -1; }
    del_rules();
    del_dns();
    run_ignore("ip route del default dev %s table %d 2>/dev/null", iface, TABLE_ID);
    run_ignore("ip -6 route del default dev %s table %d 2>/dev/null", iface, TABLE_ID);
    run_ignore("ip -6 route del unreachable default table %d 2>/dev/null", TABLE_ID);
    if (rmdir(CGROUP_PATH) < 0 && errno != ENOENT)
        fprintf(stderr, "wgrun-daemon: rmdir %s left in place: %s\n", CGROUP_PATH, strerror(errno));
}

static void usage(FILE *out)
{
    fprintf(out, "Usage: wgrun-daemon [--iface NAME] [--fwmark NUMBER]\n"
                 "Defaults: --iface %s --fwmark 0x%x (decimal or hex, nonzero)\n",
            DEFAULT_IFACE, DEFAULT_FWMARK);
}

static int parse_args(int argc, char **argv)
{
    static const struct option options[] = {
        {"iface", required_argument, NULL, 'i'},
        {"fwmark", required_argument, NULL, 'm'},
        {"help", no_argument, NULL, 'h'},
        {0}
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "i:m:h", options, NULL)) != -1) {
        switch (opt) {
        case 'i': {
            /* The name is interpolated into shell commands. */
            const char *valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
            size_t len = strlen(optarg);
            if (!len || len >= IFNAMSIZ || optarg[0] == '-' || strspn(optarg, valid) != len ||
                !strcmp(optarg, ".") || !strcmp(optarg, "..")) {
                fprintf(stderr, "wgrun-daemon: invalid interface name\n");
                return -1;
            }
            iface = optarg;
            break;
        }
        case 'm': {
            char *end;
            int base = !strncasecmp(optarg, "0x", 2) ? 16 : 10;
            errno = 0;
            unsigned long value = strtoul(optarg, &end, base);
            if (errno || optarg[0] < '0' || optarg[0] > '9' || *end || !value || value > UINT32_MAX) {
                fprintf(stderr, "wgrun-daemon: invalid fwmark\n");
                return -1;
            }
            fwmark = (uint32_t)value;
            break;
        }
        case 'h': usage(stdout); exit(0);
        default: return -1;
        }
    }
    return optind == argc ? 0 : -1;
}

int main(int argc, char **argv)
{
    if (parse_args(argc, argv) < 0) {
        usage(stderr);
        return 2;
    }

    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if (wait_iface() < 0) return 0;
    if (setup_cgroup() < 0) return 1;
    if (setup_bpf() < 0) { cleanup(); return 1; }
    if (setup_routes() < 0) { cleanup(); return 1; }
    if (setup_dns() < 0) { cleanup(); return 1; }
    if (setup_socket() < 0) { cleanup(); return 1; }

    fprintf(stderr, "wgrun-daemon: ready iface=%s mark=0x%x table=%d pref=%d dns=%s cgroup=%s sock=%s\n",
            iface, fwmark, TABLE_ID, RULE_PREF, DNS_ADDR, CGROUP_PATH, SOCK_PATH);

    unsigned int last_idx = if_nametoindex(iface);
    while (!stop_flag) {
        struct pollfd pfd = { .fd = listen_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 500);
        if (pr > 0 && (pfd.revents & POLLIN))
            handle_client();

        /* 隧道接口被重建（ifindex 变化）时，重新下发路由规则 */
        unsigned int idx = if_nametoindex(iface);
        if (idx != last_idx) {
            if (idx > 0 && iface_is_up()) {
                if (setup_routes() == 0 && setup_dns() == 0) {
                    fprintf(stderr, "wgrun-daemon: %s recreated (ifindex %u), routes reapplied\n",
                            iface, idx);
                    last_idx = idx;
                }
            } else if (idx == 0) {
                last_idx = 0;
            }
        }
    }

    fprintf(stderr, "wgrun-daemon: stopping\n");
    cleanup();
    return 0;
}
