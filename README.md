# wgrun

`wgrun` 是一个基于 eBPF 的“按进程走隧道的网络出口”工具。

用法是在命令前加 `wgrun`，该命令及其所有子进程新建的 socket 会自动打上 `SO_MARK=1`，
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
     - 路由表 `100`：默认路由指向隧道接口（IPv4 + IPv6）；
     - `fwmark 0x1 lookup 100 pref 30000`；
     - 私有/本地网段（`10/8`、`172.16/12`、`192.168/16`、`fd00::/8`、`fe80::/10`）仍走 `main` 表，不进隧道；
   - 监听 Unix socket `/run/wgrun.sock`；
   - 当隧道接口被重建（ifindex 变化）时自动重下路由规则。
2. BPF 程序对所有在该 cgroup 中创建的 socket 设置 `SO_MARK=1`，配合 fwmark 策略路由实现分流。
3. **wgrun** 是一个很小的客户端：
   - 通过 Unix socket 告诉 daemon “把我的 PID 加入 cgroup”；
   - daemon 用 `SO_PEERCRED` 校验来者身份并写入 `cgroup.procs`；
   - 客户端随后 `execvp` 目标命令，子进程自动继承 cgroup 与 eBPF 标记。

因为 cgroup 归属是按进程继承的，所以无需 `LD_PRELOAD`，也支持静态链接程序（Go 等）以及
ICMP/UDP/TCP/QUIC；DNS 请求也随进程走隧道。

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

## 路径与常量

| 项目 | 值 |
| --- | --- |
| 隧道接口 | `wg1` |
| fwmark | `0x1` |
| 路由表 | `100` |
| 规则优先级 | `30000`（本地网段例外 `29001`–`29003`） |
| cgroup | `/sys/fs/cgroup/wgrun` |
| 控制 socket | `/run/wgrun.sock` |
| BPF 对象 | `/usr/local/lib/wgrun/sockmark.bpf.o` |

以上常量目前写死在 `wgrun-daemon.c` 顶部，修改后需重新编译。

## 注意

- `wgrun` 客户端与 daemon 之间的控制 socket 权限为 `0666`，即本机任意用户都可把自己的进程
  放入 cgroup 走隧道；请按需收紧权限或限制访问。
- daemon 需要 root 权限（创建 cgroup、attach BPF、修改路由/规则）。
- 私有地址段被强制排除在隧道外；若需要让私有地址走隧道，需自行修改 `setup_routes()`。
