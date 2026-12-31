#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define SOL_SOCKET 1
#define SO_MARK 36

/* Initialized by the daemon before load. */
const volatile __u32 fwmark = 0;

SEC("cgroup/sock_create")
int set_mark(struct bpf_sock *sk)
{
    __u32 mark = fwmark;
    bpf_setsockopt(sk, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    return 1;
}

char LICENSE[] SEC("license") = "Proprietary";
