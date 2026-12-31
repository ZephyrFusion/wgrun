#include "config.h"
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct config cfg = {
    .iface = "wg1", .fwmark = 0x4604d76dU, .table = 100, .priority = 30000,
    .dns_enabled = true,
    .dns4 = "1.1.1.1", .dns6 = "2606:4700:4700::1111",
    .cgroup = CG_ROOT "wgrun", .socket_path = "/run/wgrun.sock", .nft_table = "wgrun",
};

enum { TABLE = 256, PRIORITY, DNS4, DNS6, DNS_ENABLED, BYPASS, CGROUP, SOCK, NFT };
static const struct key {
    const char *section, *name;
    int id;
} keys[] = {
    {"network", "iface", 'i'}, {"network", "fwmark", 'm'},
    {"network", "table", TABLE}, {"network", "priority", PRIORITY},
    {"dns", "enabled", DNS_ENABLED},
    {"dns", "ipv4", DNS4}, {"dns", "ipv6", DNS6}, {"routing", "bypass", BYPASS},
    {"instance", "cgroup", CGROUP}, {"instance", "socket", SOCK},
    {"instance", "nft-table", NFT}, {0}
};

static char *trim(char *s)
{
    while (isspace((unsigned char)*s)) s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) *--end = 0;
    return s;
}

static bool number(const char *s, uint32_t *out, uint32_t min, uint32_t max, bool hex)
{
    char *end;
    errno = 0;
    unsigned long n = strtoul(s, &end, hex && !strncasecmp(s, "0x", 2) ? 16 : 10);
    if (errno || !isdigit((unsigned char)*s) || *end || n < min || n > max) return false;
    *out = n;
    return true;
}

/* Never pass unvalidated strings into ip or nft commands. */
static bool name_ok(const char *s, const char *extra)
{
    if (!*s || *s == '-' || !strcmp(s, ".") || !strcmp(s, "..")) return false;
    for (; *s; s++)
        if (!isalnum((unsigned char)*s) && !strchr(extra, *s)) return false;
    return true;
}

static bool copy(char *dest, size_t size, const char *value)
{
    if (strlen(value) >= size) return false;
    strcpy(dest, value);
    return true;
}

static bool add_prefix(char *s)
{
    char *slash = strchr(s, '/');
    if (!slash || cfg.count == MAX_BYPASS) return false;
    *slash++ = 0;
    struct prefix *p = &cfg.bypass[cfg.count];
    p->family = strchr(s, ':') ? AF_INET6 : AF_INET;
    uint32_t bits, width = p->family == AF_INET ? 32 : 128;
    unsigned char addr[16];
    char text[INET6_ADDRSTRLEN];
    if (!number(slash, &bits, 0, width, false) || inet_pton(p->family, s, addr) != 1) return false;
    for (unsigned i = bits; i < width; i++)
        if (addr[i / 8] & (0x80 >> (i % 8))) return false;
    if (!inet_ntop(p->family, addr, text, sizeof(text))) return false;
    snprintf(p->cidr, sizeof(p->cidr), "%s/%u", text, bits);
    for (size_t i = 0; i < cfg.count; i++)
        if (!strcmp(cfg.bypass[i].cidr, p->cidr)) return true;
    cfg.count++;
    return true;
}

static bool set_value(int id, char *s, bool *seen_bypass)
{
    unsigned char addr[16];
    switch (id) {
    case 'i': return name_ok(s, "_.-") && copy(cfg.iface, sizeof(cfg.iface), s);
    case 'm': return number(s, &cfg.fwmark, 1, UINT32_MAX, true);
    case TABLE:
        return number(s, &cfg.table, 1, UINT32_MAX, false) && (cfg.table < 253 || cfg.table > 255);
    case PRIORITY: return number(s, &cfg.priority, 2, 32765, false);
    case DNS_ENABLED:
        if (!strcasecmp(s, "true") || !strcmp(s, "1")) cfg.dns_enabled = true;
        else if (!strcasecmp(s, "false") || !strcmp(s, "0")) cfg.dns_enabled = false;
        else return false;
        return true;
    case DNS4: return inet_pton(AF_INET, s, addr) == 1 && copy(cfg.dns4, sizeof(cfg.dns4), s);
    case DNS6: return inet_pton(AF_INET6, s, addr) == 1 && copy(cfg.dns6, sizeof(cfg.dns6), s);
    case BYPASS:
        if (!*seen_bypass || !*s) cfg.count = 0;
        *seen_bypass = true;
        if (!*s) return true;
        while (s)
            if (!add_prefix(trim(strsep(&s, ",")))) return false;
        return true;
    case CGROUP:
        return !strncmp(s, CG_ROOT, strlen(CG_ROOT)) && name_ok(s + strlen(CG_ROOT), "_.-") &&
               copy(cfg.cgroup, sizeof(cfg.cgroup), s);
    case SOCK:
        return !strncmp(s, "/run/", 5) && name_ok(s + 5, "_.-") && copy(cfg.socket_path, sizeof(cfg.socket_path), s);
    case NFT:
        return isalpha((unsigned char)*s) && name_ok(s, "_-") && copy(cfg.nft_table, sizeof(cfg.nft_table), s);
    default: return false;
    }
}

static bool read_config(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return false; }
    char line[8192], section[32] = "";
    unsigned n = 0;
    bool seen = false;
    while (fgets(line, sizeof(line), f)) {
        n++;
        if (!strchr(line, '\n') && !feof(f)) goto invalid;
        line[strcspn(line, "#;")] = 0;
        char *s = trim(line);
        if (!*s) continue;
        const struct key *k;
        if (*s == '[' && s[strlen(s)-1] == ']') {
            s[strlen(s)-1] = 0;
            if (!copy(section, sizeof(section), trim(s + 1))) goto invalid;
            for (k = keys; k->name && strcmp(section, k->section); k++);
            if (!k->name) goto invalid;
        } else {
            char *key = trim(strsep(&s, "="));
            if (!s) goto invalid;
            for (k = keys; k->name; k++)
                if (!strcmp(section, k->section) && !strcmp(key, k->name)) break;
            if (!k->name || !set_value(k->id, trim(s), &seen)) goto invalid;
        }
    }
    if (ferror(f)) { perror(path); fclose(f); return false; }
    fclose(f);
    return true;
invalid:
    fprintf(stderr, "%s:%u: invalid configuration\n", path, n);
    fclose(f);
    return false;
}

static void usage(void)
{
    puts("Usage: wgrun-daemon [-c FILE] [--check] [options]\n"
         "  -i, --iface NAME    -m, --fwmark NUMBER   --table ID   --priority N\n"
         "  --bypass CIDR,... (repeatable; empty clears)\n"
         "  --dns IPv4   --dns6 IPv6   --no-dns   --enable-dns\n"
         "  --cgroup /sys/fs/cgroup/NAME   --socket /run/NAME   --nft-table NAME\n"
         "  CLI overrides -c/--config FILE. --check validates without changing the system.");
}

int parse_args(int argc, char **argv)
{
    static const struct option options[] = {
        {"config", 1, NULL, 'c'}, {"iface", 1, NULL, 'i'}, {"fwmark", 1, NULL, 'm'},
        {"table", 1, NULL, TABLE}, {"priority", 1, NULL, PRIORITY},
        {"dns", 1, NULL, DNS4}, {"dns6", 1, NULL, DNS6}, {"no-dns", 0, NULL, 'n'},
        {"enable-dns", 0, NULL, 'e'}, {"bypass", 1, NULL, BYPASS},
        {"cgroup", 1, NULL, CGROUP}, {"socket", 1, NULL, SOCK}, {"nft-table", 1, NULL, NFT},
        {"check", 0, NULL, 'C'}, {"help", 0, NULL, 'h'}, {0}
    };
    char defaults[] = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
    bool seen = false, check = false;
    if (!set_value(BYPASS, defaults, &seen)) return -1;
    const char *file = NULL;
    for (int pass = 0; pass < 2; pass++) {
        optind = 0;
        seen = false;
        int opt;
        while ((opt = getopt_long(argc, argv, "c:i:m:h", options, NULL)) != -1) {
            if (opt == '?') return -1;
            if (opt == 'h') { usage(); exit(0); }
            if (!pass) {
                if (opt == 'c') {
                    if (file) { fprintf(stderr, "only one config file allowed\n"); return -1; }
                    file = optarg;
                }
            } else if (opt == 'C') check = true;
            else if (opt == 'n' || opt == 'e') cfg.dns_enabled = opt == 'e';
            else if (opt != 'c' && !set_value(opt, optarg, &seen)) {
                fprintf(stderr, "invalid option value near %s\n", argv[optind-1]);
                return -1;
            }
        }
        if (optind != argc) { fprintf(stderr, "unexpected argument: %s\n", argv[optind]); return -1; }
        if (!pass && file && !read_config(file)) return -1;
    }
    if (check) {
        printf("iface=%s fwmark=0x%x table=%u priority=%u bypass=%zu dns=%s\n",
               cfg.iface, cfg.fwmark, cfg.table, cfg.priority,
               cfg.count, cfg.dns_enabled ? "on" : "off");
        exit(0);
    }
    return 0;
}
