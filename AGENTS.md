# AGENTS.md

给在本仓库工作的 AI 助手 / 开发者的说明。

## 项目概览

`wgrun` 让指定命令及其子进程通过 WireGuard 接口出网，其他进程保持直连。

组件：

- `sockmark.bpf.c` — eBPF `cgroup/sock_create` 程序，给新 socket 设置 配置的 `SO_MARK`。
- `wgrun-daemon.c` — 守护进程：建 cgroup、attach BPF、配置策略路由、强制 DNS=1.1.1.1 / 纯 IPv4、提供 Unix socket 控制接口。
- `wgrun.c` — 客户端启动器：请求 daemon 把自身 PID 加入 cgroup，然后 `execvp` 目标命令。
- `Makefile` — 构建规则（`make` 生成 `sockmark.bpf.o`、`wgrun-daemon`、`wgrun`）。

## 约定

- 源码为 C，C 风格与现有代码保持一致：4 空格缩进、`snprintf` 构造命令、注释可中英文。
- `--iface` 和 `--fwmark` 在 daemon 启动时解析，fwmark 在加载 BPF 前写入 `.rodata`（仅此一个变量）。其他路径/常量集中在 `wgrun-daemon.c` 顶部宏定义中（`TABLE_ID`、`RULE_PREF`、
  `DNS_ADDR`、`NFT_TABLE`、`CGROUP_PATH`、`SOCK_PATH`、`BPF_OBJ`）。改动这些常量时同步更新 README 中的表格。
- 构建产物（`sockmark.bpf.o`、`wgrun`、`wgrun-daemon`）不入库，已在 `.gitignore` 中忽略。
- 提交前运行 `make` 确认可编译；改动路由/BPF 逻辑时需在测试机上实际验证
  `wgrun curl ...` 的出口与普通进程仍为直连。
- 仓库中不得包含真实服务器地址、私钥、域名或 IP 等敏感信息。文档只描述通用原理和路径。

## 修改指引

- 新增/修改策略路由：看 `setup_routes()` 与 `del_rules()`，两者必须成对更新，避免残留规则。
- DNS / IPv6 策略：`setup_dns()` 用独立 nft 表 `inet wgrun`（优先于 OUTPUT，nat 钩子）
  把 匹配配置标记 的 UDP/TCP 53 包 DNAT 到 `DNS_ADDR`（v4）/ `DNS_ADDR6`（v6）；`del_dns()` 删表。
  IPv6 现在也走隧道：表 `100` 里放 `default dev wg1`（`ip -6 route replace default dev wg1 table 100`），
  不再用 `unreachable`（仍不建 v6 私有网段例外规则）。
  改动后需验证：`wgrun dig @<任意服务器>` 的查询实际出口是隧道（可用 `whoami.cloudflare`
  CH TXT 看客户端 IP），`wgrun curl -6 https://ifconfig.co/json` 应出 raye 的 IPv6 出口
  （`2607:8700:5500:9e1::2`），而未用 wgrun 的进程 IPv6/DNS 不受影响（本机原生 `240e:...`）。
- 新增控制命令：扩展 `wgrun-daemon.c` 的 `handle_client()` 协议，并同步 `wgrun.c`。
- 权限相关逻辑：daemon 使用 `SO_PEERCRED` 获取客户端 PID，写入 `cgroup.procs`。
- 接口重建自愈：`main()` 循环中轮询 `if_nametoindex(iface)`，变化时重下路由。
