# AGENTS.md

给在本仓库工作的 AI 助手 / 开发者的说明。

## 项目概览

`wgrun` 让指定命令及其子进程通过 WireGuard 接口出网，其他进程保持直连。

组件：

- `sockmark.bpf.c` — eBPF `cgroup/sock_create` 程序，给新 socket 设置 配置的 `SO_MARK`。
- `wgrun-daemon.c` — 守护进程：建 cgroup、attach BPF、配置策略路由、按配置设置双栈 DNS、提供 Unix socket 控制接口。
- `wgrun.c` — 客户端启动器：请求 daemon 把自身 PID 加入 cgroup，然后 `execvp` 目标命令。
- `Makefile` — 构建规则（`make` 生成 `sockmark.bpf.o`、`wgrun-daemon`、`wgrun`）。

## 约定

- 源码为 C，C 风格与现有代码保持一致：4 空格缩进、`snprintf` 构造命令、注释可中英文。
- `config.c` / `config.h` 处理内置值、INI 与命令行。同步更新 `wgrun.conf`、README 和 `tests/`。
- `fwmark` 在加载 BPF 前写入 `.rodata`（仅此一个变量）。IPv4/IPv6 使用同一套路由设置。
- 构建产物（`sockmark.bpf.o`、`wgrun`、`wgrun-daemon`）不入库，已在 `.gitignore` 中忽略。
- 提交前运行 `make` 确认可编译；改动路由/BPF 逻辑时需在测试机上实际验证
  `wgrun curl ...` 的出口与普通进程仍为直连。
- 仓库中不得包含真实服务器地址、私钥、域名或 IP 等敏感信息。文档只描述通用原理和路径。

## 修改指引

- `setup_routes()`、`change_rule()` 与 `del_routes()` 必须成对更新。所有规则（包括 bypass）都要限定 fwmark，不能仅按优先级删除。
- `setup_dns()` 仅在配置启用时创建专用 nft 表，cleanup 只清理本实例创建的资源。
- 测试：`make && bash tests/config.sh && sudo bash tests/netns.sh`，另实测双栈出口和 DNS。
- 新增控制命令：扩展 `wgrun-daemon.c` 的 `handle_client()` 协议，并同步 `wgrun.c`。
- 权限相关逻辑：daemon 使用 `SO_PEERCRED` 获取客户端 PID，写入 `cgroup.procs`。
- 接口重建自愈：`main()` 循环中轮询 `if_nametoindex(cfg.iface)`，变化时重下路由。
