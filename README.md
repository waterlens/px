# px

按需拉起本地 `mihomo`，把一个程序及其全部子进程的流量导入指定节点，并由内核拒绝其他出站连接。支持 Linux 和 macOS。

只隔离网络和指定的可执行文件，不隔离文件系统。

## 安装

```sh
curl -fsSL https://raw.githubusercontent.com/waterlens/px/main/install.sh | sh
```

脚本按系统和架构下载最新的 Release（Linux 为 musl 静态链接版），校验 `SHA256SUMS` 后把 `px` 装到 `${PX_INSTALL_DIR:-$HOME/.local/bin}`。再次运行即升级，正在运行的 px 不受影响。

```sh
curl -fsSL https://raw.githubusercontent.com/waterlens/px/main/install.sh | sh -s -- --version v0.1.0
./install.sh --local   # 在源码目录中用 cargo build --release --locked 构建并安装
```

从 fork 安装时用 `--repo <owner>/<repo>` 或 `PX_REPO` 指定仓库。仓库为私有时无法匿名下载，请克隆后用 `--local`。

配置目录是 `${XDG_CONFIG_HOME:-$HOME/.config}/px/`。其中缺少 `config.toml` 或 `mihomo.yaml.tmpl` 时，脚本复制示例并设为 `0600`（节点链接含有凭据）；已有的文件，包括软链接，一律不动。之后把 `config.toml` 中的示例节点换成自己的。

`--link mytool,other` 在 `px` 旁边创建这两个指向它的软链接，分别使用 `[targets.mytool]` 和 `[targets.other]`。同名的真实程序已经在那里时，脚本拒绝覆盖，也不做其他改动：先把它移到别处，把对应 target 的 `bin` 设为新路径，再重新运行。

卸载：删除 `px`、指向它的软链接和配置目录。

`mihomo` 依次从 `PATH` 和 `~/.local/bin/mihomo` 查找。都没有时，从 GitHub 下载最新版到后者（需要 `curl` 和 `gzip`）。

## 用法

```sh
# 1. 软链接：名字对应 [targets.mytool]，所有参数原样传给目标
ln -s "$(command -v px)" ~/.local/bin/mytool   # 或安装时加 --link mytool
mytool --any --flags

# 2. 环境变量指定目标（变量名由 target_env_vars 配置）
PX_TARGET=mytool px --any --flags

# 3. 包装任意命令
px -n node_a -- curl https://example.com
px --url 'anytls://password@example.com' --scheme socks5h -- git fetch
```

节点优先级：`--url` > `--node` > `PX_URL` > `PX_NODE` > `target.node` > `default_node`。

`--url` 的内容会出现在 `ps` 中，临时节点建议改用 `PX_URL`。

`PX_CONFIG` 指定配置文件，默认为 `${XDG_CONFIG_HOME:-$HOME/.config}/px/config.toml`（`XDG_CONFIG_HOME` 为空或相对路径时忽略）。`PX_VERBOSE=1` 在 stderr 输出调试信息。px 自身的输出只写 stderr（`--help` 和 `--version` 除外）。

退出码与目标程序一致；目标被信号终止时，px 也以同一信号结束。px 自身出错（含未知的目标名或节点名）返回 1，用法错误 2，程序不可执行 126，找不到程序 127。

全部配置项见 [`config.example.toml`](config.example.toml)，内置模板见 [`assets/mihomo.yaml.tmpl`](assets/mihomo.yaml.tmpl)。自定义模板须把 `{{LISTEN_PORT}}` 用于 `mixed-port`、`port` 或 `socks-port`；写在 `listeners:` 里时 px 无法确认端口归属，会拒绝启动。

## 工作方式

```
px（父进程，不进沙箱）
├─ mihomo                        监听宿主机 127.0.0.1:<port>
├─ bridge.sock → 127.0.0.1:<port>          仅 Linux 命名空间模式
├─ px __bridge                   在隔离网络内把 127.0.0.1:<port> 转发到 bridge.sock
└─ px __enter-sandbox            清洗环境 → 隔离 → nono → exec 目标程序
```

| | Linux，`linux_namespaces = true` | Linux，关闭或系统不支持 | macOS |
|---|---|---|---|
| 网络 | 只有回环的网络命名空间，加 Landlock | Landlock 限端口，seccomp 逐个核对目标地址 | Seatbelt |
| 屏蔽程序 | 只读 bind mount，绝对路径也拦得住 | 只在 `PATH` 前放遮罩，绝对路径拦不住 | Seatbelt `process-exec` |
| 宿主服务 | 用空文件或空目录遮罩 systemd、D-Bus 和 `mask_paths` | 拒绝连接同一批 socket，普通文件仍可见 | Seatbelt 禁止 launchd 任务、LaunchServices 和 Apple Event |

系统不支持非特权命名空间时，Linux 自动使用第二种方式，仅在 `PX_VERBOSE=1` 时提示。

任何一步隔离失败，目标程序都不会启动。两个容易漏掉的出口也已堵上：

- **节点不可用时的直连**：mihomo 解析不了节点链接时，`mihomo -t` 仍报成功，代理组却退化为直连。px 在启动目标前检查代理组，发现退化就报错退出；过旧、无法检查的 mihomo 同样拒绝使用。
- **本地 DNS**：目标访问不到 systemd-resolved、avahi、nscd 和 mDNSResponder 的 socket，程序自己发起的本地域名解析会直接失败。

## 已知限制

- **可以请沙箱外的程序代劳。** systemd、D-Bus 和 `mask_paths` 之外的 Unix socket 仍然可用，其中能执行命令的服务，例如沙箱外的 tmux、nvim、Docker，会让程序在沙箱外联网。不需要的可以加进 `mask_paths`。px 防的是程序自己绕过代理，不防蓄意逃逸。
- 依赖 D-Bus 会话总线的功能在沙箱内不可用，例如通过 Secret Service 保存密码。
- 启动 px 时已经打开、并由它继承的 socket 仍然可用，不受限制。
- 宿主服务重启并重建 socket 文件后（如 D-Bus、systemd-resolved），正在运行的沙箱会失去对该文件的遮罩，重新启动 px 即可恢复。被遮罩的目录不受影响。
- **Linux 不使用命名空间时更弱。** 蓄意的程序可以改写临时目录里的配置并向 mihomo 发 `SIGHUP`，使其改为直连；也可以不 `bind` 直接 `listen`，接受外部连入。连接由 px 代为建立，因此多线程程序偶尔会收到 `EINTR`，有连接卡住时 Ctrl+Z 也可能停不下来；5.19 之前的内核上，连接时频繁收到信号的程序可能卡住。
- `deny_executables` 按文件屏蔽：复制一份再执行拦不住，事先存在的硬链接也拦不住；macOS 上给程序所在的目录改名后同样拦不住；如果该文件由多个命令共用（如 busybox），这些命令会一起被屏蔽。
- 目标程序不能绑定 TCP 端口，也访问不到宿主机的本地服务。`no_proxy` 中的地址会被程序当作直连，因而同样被拒绝。
- 不认代理变量、或自带代理配置指向别处（如 git 的 `http.proxy`）的程序无法联网。`git` 请用 HTTPS 地址；`ssh` 需要自行指定代理，命名空间模式下还要跳过系统配置（其中属于 root 的文件会显示为 `nobody`，被 ssh 拒绝）：

  ```sh
  ssh -F none -o ProxyCommand="ncat --proxy-type http --proxy ${https_proxy#http://} %h %p" git@github.com
  ```

- 沙箱内 `sudo` 等 setuid 程序不能提权（macOS 上包括 `ps`，无法启动）；Linux 上不能运行 32 位 x86 程序，也不能再嵌套 bwrap 一类的沙箱。
- 目标留在后台的子进程不会随 px 结束，但已经没有网络。
- 需要内核支持 Landlock（5.13 起）。
- px 被 `SIGKILL` 时会留下一个仅本人可读的临时目录，如果恰好在启动的一瞬间，其中还有节点链接；macOS 上 mihomo 和目标程序也会继续运行，需要手动结束。

## 测试

```sh
cargo test
```

测试用内置的假 `mihomo` 和假的 `curl`（用于 `install.sh`），不需要外网。CI 对每个 PR 和 `main` 在 Linux 与 macOS 上运行 `cargo fmt --all -- --check`、`cargo clippy --all-targets -- -D warnings` 和 `cargo test`。

## 发版

1. 修改 `Cargo.toml` 中的 `version`，运行 `cargo check` 同步 `Cargo.lock`，提交。
2. 打标签并推送：`git tag v<version> && git push origin v<version>`。

Release 工作流先核对标签与 `Cargo.toml` 的版本，再构建 `x86_64`、`aarch64` 两种架构的 Linux（musl 静态链接）和 macOS 版本，每个打包为 `px-<tag>-<target>.tar.gz`，连同 `SHA256SUMS` 发布到 GitHub Release。`install.sh` 默认安装最新的 Release；带 `-` 的标签（如 `v0.2.0-rc.1`）发布为预发布版，只能用 `--version` 安装。
