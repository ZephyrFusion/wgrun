# wgrun

`wgrun` 是一个基于 eBPF 的“按进程走隧道的网络出口”工具。

用法是在命令前加 `wgrun`，该命令及其所有子进程新建的 socket 会自动打上 `SO_MARK`（默认 `0x4604d76d`），
随后被策略路由送进指定的 WireGuard 接口；其他进程完全不受影响。

```bash
wgrun curl https://example.com
wgrun ./my-app
wgrun bash -c 'echo hi; curl ifconfig.me'
wgrun sudo apt update
```

## 原理

1. **wgrun-daemon** 常驻运行，负责：
   - 创建 cgroup `/sys/fs/cgroup/wgrun`；
   - 将 `sockmark.bpf.o` 中的 `cgroup/sock_create` 程序 attach 到该 cgroup；
   - 在指定接口（默认 `wg1`）上配置策略路由：
     - 路由表 `100`：IPv4 和 IPv6 默认路由都指向隧道接口（`default dev wg1`）；
     - `fwmark 0x4604d76d lookup 100 pref 30000`（IPv4/IPv6 各一条）；
     - 私有/本地网段（`10/8`、`172.16/12`、`192.168/16`）仍走 `main` 表，不进隧道；
   - 加载独立的 nftables 表 `inet wgrun`，把带 `mark 0x4604d76d` 的 DNS 请求（UDP/TCP 53）
     全部 DNAT 到 `1.1.1.1:53`（IPv6 的 DNS 查询 DNAT 到 `[2606:4700:4700::1111]:53`），因此 wgrun 进程无论 `/etc/resolv.conf` 里配的是什么
     DNS 服务器，实际查询都走隧道出口的 `1.1.1.1`；
   - 监听 Unix socket `/run/wgrun.sock`；
   - 当隧道接口被重建（ifindex 变化）时自动重下路由规则。
2. BPF 程序对所有在该 cgroup 中创建的 socket 设置 `SO_MARK`（默认 `0x4604d76d`），配合 fwmark 策略路由实现分流。
3. **wgrun** 是一个很小的客户端：
   - 通过 Unix socket 告诉 daemon “把我的 PID 加入 cgroup”；
   - daemon 用 `SO_PEERCRED` 校验来者身份并写入 `cgroup.procs`；
   - 客户端随后 `execvp` 目标命令，子进程自动继承 cgroup 与 eBPF 标记。

因为 cgroup 归属是按进程继承的，所以无需 `LD_PRELOAD`，也支持静态链接程序（Go 等）以及
ICMP/UDP/TCP/QUIC；DNS 请求也随进程走隧道，并被强制指向 `1.1.1.1`。

IPv4 和 IPv6 都走隧道（出口取决于 tunnel 服务端，本机部署下 raye 的 IPv4 `144.34.131.147` /
IPv6 `2607:8700:5500:9e1::2`）。隧道端不支持 IPv6 时 `AF_INET6` 连接会失败，请用 IPv4；
非 wgrun 进程的 IPv6 完全不受影响。

## 构建

依赖：

- `clang`（支持 `-target bpf`）
- `libbpf` / `libelf` / `zlib` 开发包
- `gcc`、`make`

```bash
make
```

产物：

- `sockmark.bpf.o` — eBPF 对象
- `wgrun-daemon` — 守护进程
- `wgrun` — 客户端启动器

## 安装与运行

```bash
make
sudo install -Dm755 wgrun-daemon /usr/local/lib/wgrun/wgrun-daemon
sudo install -Dm644 sockmark.bpf.o /usr/local/lib/wgrun/sockmark.bpf.o
sudo install -Dm755 wgrun /usr/local/bin/wgrun

sudo /usr/local/lib/wgrun/wgrun-daemon
```

通常由进程管理工具（如服务管理器）拉起该 daemon。停止时（SIGTERM/SIGINT）它会删除策略路由、
卸载 BPF 程序并移除 cgroup。

## 启动参数

```bash
sudo /usr/local/lib/wgrun/wgrun-daemon --iface wg0 --fwmark 0x1234
```

- `--iface`（`-i`）：隧道接口名，最多 15 个字符，支持字母、数字、`_`、`.`、`-`，不能以 `-` 开头。daemon 等待接口启用。
- `--fwmark`（`-m`）：非零 32 位无符号整数，支持十进制或 `0x` 前缀的十六进制。请选择未被其他路由策略占用的值。
- 两项可分别省略，默认值见下表。`--help` 显示用法。

首次升级需同时安装 daemon 和 BPF 对象。之后修改服务启动参数并重启即可，无需重新编译。
更换 fwmark 后，旧 socket 仍持有原标记，不再匹配新规则，请重建连接。

## 路径与默认值

| 项目 | 值 |
| --- | --- |
| 隧道接口 | `wg1` |
| fwmark | `0x4604d76d` |
| 路由表 | `100` |
| 规则优先级 | `30000`（本地网段例外 `29001`–`29003`） |
| DNS | `1.1.1.1:53`（UDP/TCP，DNAT，仅 IPv4） |
| nftables 表 | `inet wgrun`（退出时删除） |
| cgroup | `/sys/fs/cgroup/wgrun` |
| 控制 socket | `/run/wgrun.sock` |
| BPF 对象 | `/usr/local/lib/wgrun/sockmark.bpf.o` |

除接口和 fwmark 外，其余常量在 `wgrun-daemon.c` 顶部，修改后需重新编译。

## 注意

- `wgrun` 客户端与 daemon 之间的控制 socket 权限为 `0666`，即本机任意用户都可把自己的进程
  放入 cgroup 走隧道；请按需收紧权限或限制访问。
- daemon 需要 root 权限（创建 cgroup、attach BPF、修改路由/规则）。
- 私有地址段被强制排除在隧道外；若需要让私有地址走隧道，需自行修改 `setup_routes()`。
- DNS 拦截依赖 `nft`（nftables）；没有 nft 时 daemon 会启动失败。若只想保留隧道而不改 DNS，
  可跳过 `setup_dns()`。
