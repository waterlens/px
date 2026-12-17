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
./install.sh --local   # 在源码目录中用 cargo build --release --locked 构建并安装，需要 Rust 1.95 起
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

全部配置项见 [`config.example.toml`](config.example.toml)，内置模板见 [`assets/mihomo.yaml.tmpl`](assets/mihomo.yaml.tmpl)。自定义模板须把 `{{LISTEN_PORT}}` 用于 `mixed-port`、`port` 或 `socks-port`；写在 `listeners:` 里时 px 无法确认端口归属，会拒绝启动。只有 `socks-port` 时 `allow_ssh` 不能用，因为 ssh 经 HTTP `CONNECT` 连接。

## Tailscale 与 ssh

`allow_tailscale` 和 `allow_ssh` 默认开启，可以全局设置，也可以在 `[targets.<name>]` 中设置，后者优先；`px -- <命令>` 用全局设置。

- `allow_tailscale`：mihomo 直连 `100.64.0.0/10`、`fd7a:115c:a1e0::/48` 和 `*.ts.net`，`*.ts.net` 由 `100.100.100.100`（MagicDNS）解析。`no_proxy` 中与这些地址重叠的条目会被去掉，让程序把这些连接也交给 mihomo。
- `allow_ssh`：沙箱内的 ssh、scp、sftp 和走 ssh 的 git 不用任何设置即经过 mihomo。系统和用户的 ssh 配置照常生效，px 只在最后追加一个兜底的 `Host *`，其 `ProxyCommand` 是 `px __connect`；已有 `ProxyCommand` 或 `ProxyJump` 的主机不受影响。

内置模板让 mihomo 拒绝回环、私网、链路本地和组播地址，以及 `*.localhost` 和 `*.local`；IPv6 只放行 Tailscale 网段。自定义模板中块格式的 `rules` 和 `dns.nameserver-policy` 由 px 自动补上 Tailscale 的部分，补不上时（如流式写法）px 在 stderr 列出要手动添加的内容。要访问 `fd7a:` 开头的地址，模板须设 `ipv6: true`；设置了 `direct-nameserver` 时还须设 `direct-nameserver-follow-policy: true`，否则 `*.ts.net` 不经 MagicDNS 解析。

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
| ssh | `/etc/ssh` 的副本挂载到原处，兜底加在 `ssh_config` 末尾；它 Include 的、在别处属于 root 的文件也换成副本，否则在命名空间中属于 `nobody`，被 ssh 拒绝 | `PATH` 最前放 ssh、scp、sftp 的包装脚本，用 `-F` 传入先含用户配置、再含系统配置、最后是兜底的配置文件；没有 `GIT_SSH_COMMAND` 和 `GIT_SSH` 时设置 `GIT_SSH_COMMAND` | 同左 |

系统不支持非特权命名空间时，Linux 自动使用第二种方式，仅在 `PX_VERBOSE=1` 时提示。

任何一步隔离失败，目标程序都不会启动。两个容易漏掉的出口也已堵上：

- **节点不可用时的直连**：mihomo 解析不了节点链接时，`mihomo -t` 仍报成功，代理组却退化为直连。px 在启动目标前检查代理组，发现退化就报错退出；过旧、无法检查的 mihomo 同样拒绝使用。
- **本地 DNS**：目标访问不到 systemd-resolved、avahi、nscd 和 mDNSResponder 的 socket，程序自己发起的本地域名解析会直接失败。

## 已知限制

- **可以请沙箱外的程序代劳。** systemd、D-Bus 和 `mask_paths` 之外的 Unix socket 仍然可用，其中能执行命令的服务，例如沙箱外的 tmux、nvim、Docker，会让程序在沙箱外联网。不需要的可以加进 `mask_paths`。沙箱外已经打开的 ssh `ControlMaster` 连接同样会被复用，不经过代理。px 防的是程序自己绕过代理，不防蓄意逃逸。
- 依赖 D-Bus 会话总线的功能在沙箱内不可用，例如通过 Secret Service 保存密码。
- 启动 px 时已经打开、并由它继承的 socket 仍然可用，不受限制。
- 宿主服务重启并重建 socket 文件后（如 D-Bus、systemd-resolved），正在运行的沙箱会失去对该文件的遮罩，重新启动 px 即可恢复。被遮罩的目录不受影响。
- **Linux 不使用命名空间时更弱。** 蓄意的程序可以改写临时目录里的配置并向 mihomo 发 `SIGHUP`，使其改为直连；也可以不 `bind` 直接 `listen`，接受外部连入。连接由 px 代为建立，因此多线程程序偶尔会收到 `EINTR`，有连接卡住时 Ctrl+Z 也可能停不下来；5.19 之前的内核上，连接时频繁收到信号的程序可能卡住。
- `deny_executables` 按文件屏蔽：复制一份再执行拦不住，事先存在的硬链接也拦不住；macOS 上给程序所在的目录改名后同样拦不住；如果该文件由多个命令共用（如 busybox），这些命令会一起被屏蔽。
- 目标程序不能绑定 TCP 端口，也访问不到宿主机的本地服务；`allow_tailscale` 开启时例外，经本机的 Tailscale 地址可以访问。
- 不认代理变量、或自带代理配置指向别处（如 git 的 `http.proxy`）的程序无法联网。
- **`allow_tailscale` 开启时：** `100.64.0.0/10` 总由宿主机直连，没有 Tailscale 时这一段属于运营商 NAT 等网络，此时应关闭该开关。`*.ts.net` 下公开的 Funnel 站点也是直连，对方看到的是真实 IP。`100.100.100.100` 可以替程序解析任何域名，这些查询不经过节点。不带 `.ts.net` 的 MagicDNS 短名无法解析。
- **ssh：** 命令行自带 `-F` 时 ssh 不读系统配置，兜底随之失效。只在 `Match final` 中设置的 `ProxyCommand` 晚于兜底，不起作用。Linux 命名空间模式下，配置目录不是 `/etc/ssh` 的 ssh（如 conda 自带的）拿不到兜底。默认的 `unset_prefixes` 去掉了 `SSH_AUTH_SOCK`，沙箱内用不了 ssh-agent；需要时把 `[env]` 中这两项改为：

  ```toml
  [env]
  keep = ["HOME", "USER", "LOGNAME", "PATH", "TERM", "SHELL", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "SSH_AUTH_SOCK"]
  unset_prefixes = ["LC_"]
  ```

- **ssh，Linux 不使用命名空间时和 macOS 上：** 用绝对路径调用 ssh 或重设 `PATH` 的程序拿不到兜底，连接会被拒绝。`GIT_SSH_COMMAND` 优先于 git 的 `core.sshCommand`。系统配置 Include 的文件里再用相对路径 Include 时，ssh 会到 `~/.ssh` 下找。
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
