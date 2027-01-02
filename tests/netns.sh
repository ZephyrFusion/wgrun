#!/bin/bash
# sudo bash tests/netns.sh after make
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != inside ]]; then exec unshare -n bash tests/netns.sh inside; fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
t=$(mktemp -d)
trap 'if [[ -n ${pid:-} ]]; then kill "$pid" || :; wait "$pid" || :; fi; rm -rf "$t"' EXIT
gcc -O2 -Wall -DBPF_OBJ="\"$PWD/sockmark.bpf.o\"" -o "$t/daemon" wgrun-daemon.c config.c -lbpf -lelf -lz
sock=/run/wgrun-test-$$.sock
cat > "$t/conf" <<CONF
[network]
iface = test0
table = 201
priority = 20000
fwmark = 123
[routing]
bypass = 192.168.0.0/16,fd00::/8
[dns]
ipv4 = 9.9.9.9
ipv6 = 2620:fe::fe
[instance]
socket = $sock
cgroup = /sys/fs/cgroup/wgrun-test-$$
nft-table = wgrun_test
CONF
start() {
    "$t/daemon" -c "$t/conf" "$@" & pid=$!
    for i in {1..100}; do [[ ! -S $sock ]] || return 0; sleep .03; done
    exit 1
}
stop() { kill "$pid"; wait "$pid"; unset pid; }
link() { ip link add test0 type dummy; ip link set test0 up; }
link
ip link set lo up
# Local stand-ins for the requested DNS servers and DNAT targets.
ip addr add 192.0.2.53/32 dev lo
ip addr add 9.9.9.9/32 dev lo
ip -6 addr add 2001:db8::53/128 dev lo nodad
ip -6 addr add 2620:fe::fe/128 dev lo nodad
ip rule add pref 19999 fwmark 99 lookup main
ip -6 rule add pref 20000 fwmark 99 lookup main
start
for family in -4 -6; do
    ip "$family" rule show pref 19999 | grep 'fwmark 0x7b lookup main'
    ip "$family" rule show pref 20000 | grep 'fwmark 0x7b lookup 201'
    ip "$family" route show table 201 | grep 'default dev test0'
done
nft list table inet wgrun_test | grep -F '9.9.9.9:53'
nft list table inet wgrun_test | grep -F '[2620:fe::fe]:53'
./wgrun --socket "$sock" python3 -c 'import socket as s
for af in (s.AF_INET,s.AF_INET6): assert s.socket(af).getsockopt(s.SOL_SOCKET,s.SO_MARK)==123'
dns_test() { ./wgrun --socket "$sock" python3 tests/dns.py "$1"; }
dns_test redirect
python3 tests/dns.py unmarked
ip link del test0
link
sleep 1
ip -6 route show table 201 | grep 'default dev test0'
dns_test redirect
stop
ip rule show pref 19999 | grep 0x63
ip -6 rule show pref 20000 | grep 0x63
[[ $(ip rule; ip -6 rule) != *0x7b* ]]
[[ $(nft list tables) != *wgrun_test* ]]
start --no-dns --bypass ''
[[ $(nft list tables) != *wgrun_test* ]]
[[ $(ip rule show pref 19999; ip -6 rule show pref 19999) != *0x7b* ]]
dns_test disabled
stop
