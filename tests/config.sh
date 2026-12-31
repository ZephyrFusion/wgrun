#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
check() { ./wgrun-daemon --check "$@"; }
reject() { if check "$@" 2>/dev/null; then echo "accepted invalid args: $*" >&2; exit 1; fi; }
[[ $(check) == "$(check -c wgrun.conf)" ]]
check --table 104 --iface wg0 -c wgrun.conf --bypass 10.0.0.0/8 --bypass fd00::/8 --no-dns |
    grep -q 'iface=wg0 .* table=104 .* bypass=2 dns=off'
check --bypass '' | grep -q 'bypass=0'
reject --fwmark 0
reject --table 254
reject --priority 1
reject --iface 'wg0;id'
reject --bypass 10.1.1.1/8
reject --bypass fd00::/129
reject --dns6 1.1.1.1
reject --socket /etc/passwd
reject --cgroup /sys/fs/cgroup/..
reject --nft-table 'x;id'
reject -c <(printf '[network]\nipv6 = direct\n')
reject -c <(printf '[dns]\nenabled = typo\n')
