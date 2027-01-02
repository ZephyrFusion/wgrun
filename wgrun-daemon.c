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
#include <sys/file.h>
#include "config.h"

#ifndef BPF_OBJ
#define BPF_OBJ "/usr/local/lib/wgrun/sockmark.bpf.o"
#endif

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
    int len = vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    if (len < 0 || (size_t)len >= sizeof(cmd)) return -1;
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

static int iface_is_up(void)
{
    int idx = if_nametoindex(cfg.iface);
    if (idx <= 0) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, cfg.iface);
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
    if (mkdir(cfg.cgroup, 0755) < 0 && errno != EEXIST) {
        fprintf(stderr, "wgrun-daemon: mkdir %s: %s\n", cfg.cgroup, strerror(errno));
        return -1;
    }
    cg_fd = open(cfg.cgroup, O_RDONLY | O_DIRECTORY);
    if (cg_fd < 0) {
        fprintf(stderr, "wgrun-daemon: open cgroup: %s\n", strerror(errno));
        return -1;
    }
    if (flock(cg_fd, LOCK_EX | LOCK_NB) < 0) {
        perror("wgrun-daemon: lock cgroup");
        close(cg_fd);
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
    /* The mark is the only variable in sockmark.bpf.c's .rodata. */
    struct bpf_map *rodata = bpf_object__find_map_by_name(obj, ".rodata");
    if (!rodata || bpf_map__set_initial_value(rodata, &cfg.fwmark, sizeof(cfg.fwmark))) {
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
    if (bpf_prog_attach(prog_fd, cg_fd, BPF_CGROUP_INET_SOCK_CREATE, BPF_F_ALLOW_MULTI)) {
        fprintf(stderr, "wgrun-daemon: bpf_prog_attach: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

static bool dns_created, socket_bound;
static size_t rules_added;
static const int families[] = {4, 6};
static bool routes_added[2];

/* Use the same selectors for add and del. Never delete by preference alone. */
static int change_rule(const char *action, size_t i)
{
    if (i < cfg.count) {
        const struct prefix *p = &cfg.bypass[i];
        return run("ip -%d rule %s pref %u fwmark 0x%x to %s lookup main",
                   p->family == AF_INET ? 4 : 6, action, cfg.priority - 1, cfg.fwmark, p->cidr);
    }
    return run("ip -%d rule %s pref %u fwmark 0x%x lookup %u",
               families[i - cfg.count], action, cfg.priority, cfg.fwmark, cfg.table);
}

static int setup_routes(void)
{
    for (int i = 0; i < 2; i++) {
        /* Do not overwrite another application's default on first startup. */
        if (run("ip -%d route %s default dev %s table %u", families[i],
                routes_added[i] ? "replace" : "add", cfg.iface, cfg.table)) return -1;
        routes_added[i] = true;
    }
    /* Interface recreation removes device routes, not policy rules. */
    while (rules_added < cfg.count + 2) {
        if (change_rule("add", rules_added)) return -1;
        rules_added++;
    }
    return 0;
}

static void del_routes(void)
{
    while (rules_added) change_rule("del", --rules_added);
    for (int i = 0; i < 2; i++)
        if (routes_added[i])
            run("ip -%d route del default dev %s table %u", families[i], cfg.iface, cfg.table);
}

static int setup_dns(void)
{
    if (!cfg.dns_enabled) return 0;
    FILE *p = popen("nft -f -", "w");
    if (!p) {
        fprintf(stderr, "wgrun-daemon: popen nft: %s\n", strerror(errno));
        return -1;
    }
    fprintf(p,
            "create table inet %s\n"
            "table inet %s {\n"
            "    chain dns_out {\n"
            "        type nat hook output priority -100; policy accept;\n"
            "        ip daddr 127.0.0.0/24 return\n"
            "        ip6 daddr ::1 return\n"
            "        meta mark 0x%x meta nfproto ipv4 udp dport 53 dnat ip to %s:53\n"
            "        meta mark 0x%x meta nfproto ipv4 tcp dport 53 dnat ip to %s:53\n"
            "        meta mark 0x%x meta nfproto ipv6 udp dport 53 dnat ip6 to [%s]:53\n"
            "        meta mark 0x%x meta nfproto ipv6 tcp dport 53 dnat ip6 to [%s]:53\n"
            "    }\n"
            "}\n",
            cfg.nft_table, cfg.nft_table, cfg.fwmark, cfg.dns4, cfg.fwmark, cfg.dns4,
            cfg.fwmark, cfg.dns6, cfg.fwmark, cfg.dns6);
    int rc = pclose(p);
    if (rc == -1 || !WIFEXITED(rc) || WEXITSTATUS(rc) != 0) {
        fprintf(stderr, "wgrun-daemon: failed to load nft dns rules\n");
        return -1;
    }
    dns_created = true;
    return 0;
}

static int setup_socket(void)
{
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "wgrun-daemon: socket: %s\n", strerror(errno));
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, cfg.socket_path);
    struct stat st;
    if (lstat(cfg.socket_path, &st) == 0) {
        /* Remove only stale, root-owned sockets, never regular files. */
        if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid() ||
            connect(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 ||
            errno != ECONNREFUSED || unlink(cfg.socket_path) < 0) {
            fprintf(stderr, "wgrun-daemon: socket path in use: %s\n", cfg.socket_path);
            return -1;
        }
    }
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "wgrun-daemon: bind %s: %s\n", cfg.socket_path, strerror(errno));
        return -1;
    }
    socket_bound = true;
    if (chmod(cfg.socket_path, 0666)) { perror("chmod"); return -1; }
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
        int wfd = openat(cg_fd, "cgroup.procs", O_WRONLY);
        if (wfd < 0) {
            snprintf(reply, sizeof(reply), "ERR open cgroup.procs: %s\n", strerror(errno));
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
    if (socket_bound) unlink(cfg.socket_path);
    if (prog_fd >= 0 && cg_fd >= 0)
        bpf_prog_detach2(prog_fd, cg_fd, BPF_CGROUP_INET_SOCK_CREATE);
    if (dns_created) run("nft delete table inet %s", cfg.nft_table);
    del_routes();
    if (obj) bpf_object__close(obj);
    if (rmdir(cfg.cgroup) < 0 && errno != ENOENT)
        fprintf(stderr, "wgrun-daemon: rmdir %s left in place: %s\n", cfg.cgroup, strerror(errno));
    if (cg_fd >= 0) close(cg_fd);
}

int main(int argc, char **argv)
{
    if (parse_args(argc, argv) < 0) {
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

    fprintf(stderr, "wgrun-daemon: ready iface=%s mark=0x%x table=%u pref=%u dns=%s cgroup=%s sock=%s\n",
            cfg.iface, cfg.fwmark, cfg.table, cfg.priority, cfg.dns_enabled ? cfg.dns4 : "off", cfg.cgroup, cfg.socket_path);

    unsigned int last_idx = if_nametoindex(cfg.iface);
    while (!stop_flag) {
        struct pollfd pfd = { .fd = listen_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 500);
        if (pr > 0 && (pfd.revents & POLLIN))
            handle_client();

        /* 隧道接口被重建（ifindex 变化）时，重新下发路由规则 */
        unsigned int idx = if_nametoindex(cfg.iface);
        if (idx != last_idx) {
            if (idx > 0 && iface_is_up()) {
                if (setup_routes() == 0) {
                    fprintf(stderr, "wgrun-daemon: %s recreated (ifindex %u), routes reapplied\n",
                            cfg.iface, idx);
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
