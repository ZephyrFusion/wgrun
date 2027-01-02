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

`wgrun` 通过 Unix socket 联系 daemon。daemon 使用 `SO_PEERCRED` 获取调用方 PID，
将其加入 cgroup v2。客户端随后 `execvp` 执行目标命令，子进程继承 cgroup。
挂在 `cgroup/sock_create` 上的 eBPF 程序设置新 socket 的 `SO_MARK`，无需 `LD_PRELOAD`。

IPv4 和 IPv6 使用相同接口、fwmark、路由表和优先级。两张地址族路由表均设置
`default dev <iface>`。匹配标记的流量先按 `bypass` 查 `main`，再查隧道表。
接口重建时 daemon 自动恢复默认路由。启用 DNS 重定向时，独立的 nftables 表仅对
匹配标记的 UDP/TCP 53 请求做 DNAT，`127.0.0.0/24` 和 `::1` 直连本机解析器；不处理加密 DNS（DoH/DoT）。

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

# 首次安装；已有配置时请勿覆盖
sudo install -Dm644 wgrun.conf /etc/wgrun.conf
/usr/local/lib/wgrun/wgrun-daemon --check -c /etc/wgrun.conf
sudo /usr/local/lib/wgrun/wgrun-daemon -c /etc/wgrun.conf
```

运行需要 root、cgroup v2、iproute2、已配置的双栈隧道接口，以及（启用 DNS 重定向时）nftables。
WireGuard 的 AllowedIPs 应覆盖 `0.0.0.0/0` 和 `::/0`。daemon 会等待接口启用。

## 配置

[示例配置](wgrun.conf) 对应全部内置默认值。优先级为 **命令行 > `-c FILE` 指定的 INI > 内置值**，
与参数顺序无关。不指定 `-c` / `--config` 时不读文件。`--check` 仅验证配置语法和取值，
不检查系统资源是否可用。更改后请重启服务；更换 fwmark 后需重建旧连接。

| INI | 命令行 | 默认值或说明 |
| --- | --- | --- |
| `[network] iface` | `--iface` / `-i` | `wg1`，最长 15 字符 |
| `fwmark` | `--fwmark` / `-m` | `0x4604d76d`，非零 32 位十进制或十六进制 |
| `table` | `--table` | `100`，正整数，排除 253–255 |
| `priority` | `--priority` | `30000`，范围 2–32765；绕行规则使用该值减一 |
| `[dns] enabled` | `--enable-dns` / `--no-dns` | `true`，关闭只取消重定向，不改变路由 |
| `ipv4` | `--dns` | `1.1.1.1` |
| `ipv6` | `--dns6` | `2606:4700:4700::1111` |
| `[routing] bypass` | `--bypass` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` |
| `[instance] cgroup` | `--cgroup` | `/sys/fs/cgroup/wgrun`，必须是 cgroup 根目录的直接子目录 |
| `socket` | `--socket` | `/run/wgrun.sock`，必须直接位于 `/run` |
| `nft-table` | `--nft-table` | `wgrun`，字母开头，支持字母、数字、下划线和连字符 |

`bypass` 可混用 IPv4 和 IPv6 网络前缀，最多 128 项；用逗号分隔或多次指定。
每一配置层首次指定时替换低优先级列表，后续追加；空值 `bypass =` 或 `--bypass ''` 清空。
例如只绕行两个网段：

```bash
sudo /usr/local/lib/wgrun/wgrun-daemon -c /etc/wgrun.conf \
    --bypass 192.168.0.0/16 --bypass fd00::/8
```

## 多实例

每个实例使用独立的 fwmark、路由表、cgroup、socket 和 nftables 表。示例：

```bash
sudo /usr/local/lib/wgrun/wgrun-daemon --iface wg2 --fwmark 0x1234 --table 101 \
    --cgroup /sys/fs/cgroup/wgrun2 --socket /run/wgrun2.sock --nft-table wgrun2
# 另一个终端
wgrun --socket /run/wgrun2.sock curl https://example.com
```

## 注意

- 控制 socket 权限为 `0666`，本机任意用户都能把自己的进程放入该 cgroup。
- 请选择专用且未占用的资源。使用 SIGTERM/SIGINT 正常退出以清理规则，避免 SIGKILL
  遗留路由和 nftables 表导致重启失败。此工具不保证隧道中断时阻断直连。
- 测试：`make && bash tests/config.sh`；`sudo bash tests/netns.sh` 在隔离网络命名空间中
  测试路由、DNS 和清理逻辑，需要 Python 3、nftables 和创建临时 cgroup 的权限。
