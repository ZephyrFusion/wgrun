#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "fwmark.h"

#define SOL_SOCKET 1
#define SO_MARK 36

SEC("cgroup/sock_create")
int set_mark(struct bpf_sock *sk)
{
    __u32 mark = WGRUN_FWMARK;
    bpf_setsockopt(sk, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    return 1;
}

char LICENSE[] SEC("license") = "Proprietary";
