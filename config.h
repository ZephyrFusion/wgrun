#pragma once
#include <arpa/inet.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/un.h>

#define MAX_BYPASS 128
#define CG_ROOT "/sys/fs/cgroup/"

struct prefix {
    int family;
    char cidr[INET6_ADDRSTRLEN + 4];
};
struct config {
    char iface[IFNAMSIZ];
    uint32_t fwmark, table, priority;
    bool dns_enabled;
    char dns4[INET_ADDRSTRLEN], dns6[INET6_ADDRSTRLEN];
    struct prefix bypass[MAX_BYPASS];
    size_t count;
    char cgroup[256], socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)], nft_table[64];
};

extern struct config cfg;
int parse_args(int argc, char **argv);
