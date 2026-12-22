# px

按需启动本地 `mihomo`，将指定程序及其全部子进程的流量导入代理节点，并由内核拒绝其他出站连接。支持 Linux 和 macOS。

仅隔离网络和指定可执行文件，不隔离文件系统。

## 安装

```sh
curl -fsSL https://raw.githubusercontent.com/waterlens/px/main/install.sh | sh
```

脚本按系统和架构下载最新 Release（Linux 为 musl 静态链接版），校验 `SHA256SUMS` 后将 `px` 安装至 `${PX_INSTALL_DIR:-$HOME/.local/bin}`。重复运行即可升级，不影响运行中的进程。

```sh
curl -fsSL https://raw.githubusercontent.com/waterlens/px/main/install.sh | sh -s -- --version v0.3.0
./install.sh --local   # 在源码目录中用 cargo build --release --locked 构建并安装，需要 Rust 1.95 起
```

从 fork 安装时用 `--repo <owner>/<repo>` 或 `PX_REPO` 指定仓库。私有仓库无法匿名下载，请克隆后运行 `--local`。

配置目录为 `${XDG_CONFIG_HOME:-$HOME/.config}/px/`。缺少 `config.toml` 或 `mihomo.yaml.tmpl` 时，脚本复制示例文件并设权限为 `0600`（节点链接含凭据）；已有文件或软链接保持不变。安装后需将 `config.toml` 中的示例节点替换为实际节点。

`--link mytool,other` 在 `px` 同目录下创建指向 `px` 的同名软链接，分别对应 `[targets.mytool]` 和 `[targets.other]`。若该处已有同名真实程序，脚本拒绝覆盖且不作改动；需先将该程序移至他处，更新对应目标的 `bin` 路径后再重新运行。

卸载：先移除配置中的 `lock = true` 并运行 `px unlock` 还原已锁程序，再删除 `px`、指向 `px` 的软链接、配置目录、数据目录 `${XDG_DATA_HOME:-$HOME/.local/share}/px/`，以及 shell 启动文件中的 `px init`。若先删除了 `px` 而未还原程序，锁桩因找不到 `px` 以 127 退出，将同目录下 `.px-orig.<文件名>` 改回原名即可恢复。

`px` 依次从 `PATH` 和 `~/.local/bin/mihomo` 查找 `mihomo`；均未找到时，从 GitHub 下载最新版至 `~/.local/bin/mihomo`（需 `curl` 和 `gzip`）。

## 用法

```sh
# 1. 软链接：名字对应 [targets.mytool]，所有参数原样传给目标
px sync                  # 在影子目录为各目标建立指向 px 的软链接，见下文
mytool --any --flags

# 2. 环境变量指定目标（变量名由 target_env_vars 配置）
PX_TARGET=mytool px --any --flags

# 3. 包装任意命令
px -n node_a -- curl https://example.com
px --url 'anytls://password@example.com' --scheme socks5h -- git fetch
```

节点优先级：`--url` > `--node` > `PX_URL` > `PX_NODE` > `target.node` > `default_node`。

`--url` 参数在 `ps` 中可见，传入临时节点建议改用 `PX_URL`。

`PX_CONFIG` 指定配置文件，默认为 `${XDG_CONFIG_HOME:-$HOME/.config}/px/config.toml`（`XDG_CONFIG_HOME` 为空或相对路径时忽略）。`PX_VERBOSE=1` 向 stderr 输出调试信息。除 `--help`、`--version`、`px init` 脚本和 `px doctor` 报告外，`px` 自身输出均写入 stderr。

退出码与目标程序一致；目标因信号终止时，`px` 以同一信号退出。`px` 自身出错（含未知目标名或节点名）返回 1，参数用法错误返回 2，目标不可执行返回 126，找不到目标程序返回 127。

完整配置项见 [`config.example.toml`](config.example.toml)，内置模板见 [`assets/mihomo.yaml.tmpl`](assets/mihomo.yaml.tmpl)。自定义模板须将 `{{LISTEN_PORT}}` 用于 `mixed-port`、`port` 或 `socks-port`；用于 `listeners:` 时 `px` 无法确认端口归属，将拒绝启动。仅配置 `socks-port` 时无法使用 `allow_ssh`（SSH 转发依赖 HTTP `CONNECT`）。

### 影子目录

影子目录位于 `${XDG_DATA_HOME:-$HOME/.local/share}/px/bin`（`XDG_DATA_HOME` 为空或相对路径时忽略）。`px sync` 在该目录为所有 `shadow = true`（默认）的目标创建指向 `px` 的同名软链接，并清理失效或多余的软链接；若目标名处已有普通文件或目录则保留不动，处理完其余目标后报错并以 1 退出。`px` 安装路径变更后，重新运行 `px sync` 即可更新软链接。

`px sync`、`px lock` 及启动目标前，`px` 将自身 `mtime` 推进至目标真实可执行文件（穿透软链接与版本管理器 shim，已上锁时为 `.px-orig.<文件名>`）的 `max(mtime, ctime)`，使按 `realpath` 与文件时间戳缓存程序信息的宿主工具在目标升级或降级后能感知变更。`px` 的 `mtime` 已不早于该时间时不作改动；无法修改 `px`（如属于 `root` 或位于只读文件系统）时跳过且不报错。

`px init <shell>` 输出一段初始化脚本，立即将影子目录置于 `PATH` 首位，并在每次显示提示符前检查：若 nvm、conda、direnv、`brew shellenv` 等将其他目录插入 `PATH` 前端，则将影子目录移回首位并去重。该检查仅使用 shell 内置命令，不改变上一条命令的退出码。将以下内容加在 shell 启动文件末尾：

```sh
eval "$(px init bash)"   # ~/.bashrc（macOS 的终端读 ~/.bash_profile）
eval "$(px init zsh)"    # ~/.zshrc
px init fish | source    # ~/.config/fish/config.fish
```

置于文件末尾，是因为 zsh、fish 与 bash（5.1 起）按注册顺序执行提示符钩子，`px` 的钩子须排在其他修改 `PATH` 的钩子之后。不使用影子目录时，也可在 `PATH` 中排在真实程序之前的目录手动创建软链接（`ln -s "$(command -v px)" ~/.local/bin/mytool`，或安装时传入 `--link mytool`）。仅通过 `PX_TARGET` 调用、无需软链接的目标，可设 `shadow = false`。

### 文件锁

影子目录仅拦截通过 `PATH` 发起的调用。若需拦截脚本、定时任务或桌面入口按绝对路径直接执行的调用，可为目标设置 `lock = true` 并运行 `px lock`。

`px lock` 先更新影子目录中的软链接，再处理各 `lock = true` 目标（传入 `<目标>...` 时仅处理指定目标，即使其设为 `lock = false`）：解析 `bin` 定位真实可执行文件，将原文件保留于同目录的 `.px-orig.<文件名>`（inode、权限与签名不变，指向原路径的入口软链接亦不变），并在原路径写入具备执行权限的锁桩：

```sh
#!/bin/sh
# px-lock-v1
exec '/home/user/.local/bin/px' __locked '/opt/mytool/bin/mytool' '/opt/mytool/bin/.px-orig.mytool' "$@"
```

`px __locked` 直接向内核校验当前进程是否处于沙箱内（Linux 检查 `no_new_privs` 与 seccomp 过滤器，macOS 检查 Seatbelt 配置），不依赖 `PX_SANDBOX_ACTIVE` 等环境变量；校验通过才执行 `.px-orig.<文件名>`，否则报错并以 126 退出。

Linux 命名空间模式下，`px` 在沙箱内将主目标的 `.px-orig.<文件名>` 只读挂载回原路径（同时将 `.px-orig.<文件名>` 本身设为只读），使目标在原路径直接读取原程序且无法经这两处路径修改。Linux 非命名空间模式及 macOS 无挂载命名空间，沙箱内经锁桩以原路径为 `argv[0]` 执行 `.px-orig.<文件名>`；沙箱内再调用的其他已锁程序在各模式下均经各自锁桩执行。

包管理器升级覆盖锁桩，或 `px` 自身路径变更后，下次经 `px` 启动 `lock = true` 的目标或运行 `px lock` 时会自动重新上锁或更新锁桩。`px unlock [<目标>...]` 将指定目标（不带参数时为全部已锁文件）还原；原路径若已更新为新版本，则保留新版本并仅删除旧 `.px-orig.<文件名>`。若目标仍设为 `lock = true`，下次经 `px` 启动时会再次上锁，长期解除需先设为 `lock = false`。

以下文件跳过上锁，`px lock` 仅输出警告（退出码仍为 0），运行时仅由影子目录拦截：

- macOS 应用包（`*.app/Contents/`）内的文件。
- 属于其他用户的文件（如 `/usr/bin` 下的程序）。
- 所在目录不可写或位于只读文件系统的文件（如 `/nix/store`）。
- 路径非合法 UTF-8 的文件。
- 多命令共用的文件：从入口沿软链接到真实程序的各所在目录内，存在指向同一文件的其他可执行硬链接、软链接，或内容相同的可执行 `#!` 脚本。例如 `bin/python3 -> ../lib/python3 -> python3.12` 可正常上锁；若 `lib/` 下另有 `python -> python3.12` 则跳过。

版本管理器的 shim 属于多命令共用文件。检测到 shim 时，`px` 定位对应版本管理器并运行 `<管理器> which <命令>`，对解析出的真实程序上锁，shim 本身保持不变；未能解析出独立程序时跳过。文件锁仅作用于上锁时激活的版本；经 `px` 启动 `lock = true` 的目标时，也会自动锁定当前激活版本。

### 自检

`px doctor` 向 stdout 输出只读自检报告，不修改文件，也不下载 `mihomo`（仅在解析 shim 时调用版本管理器）。全局检查配置文件与权限、影子目录是否位于 `PATH` 首位、`mihomo` 可执行文件、沙箱运行模式，以及 `allow_ssh` 与 `allow_tailscale` 状态；随后逐个检查目标的 `PATH` 首个命中项、`bin` 解析路径、文件锁状态，以及 `PATH` 中的其他同名程序。每项结果标为 `OK`、`WARN`、`FAIL`、`OFF` 或 `NONE`；存在 `FAIL` 时退出码为 1，否则为 0。

## Tailscale 与 ssh

`allow_tailscale` 和 `allow_ssh` 默认开启，可全局配置，也可在 `[targets.<name>]` 中按目标覆盖；`px -- <命令>` 使用全局配置。

- `allow_tailscale`：`mihomo` 直连 `100.64.0.0/10`、`fd7a:115c:a1e0::/48` 和 `*.ts.net`，`*.ts.net` 由 `100.100.100.100`（MagicDNS）解析。`px` 自动剔除 `no_proxy` 中与上述地址重叠的条目，使相关连接统一经 `mihomo` 转发。
- `allow_ssh`：沙箱内的 `ssh`、`scp`、`sftp` 及基于 SSH 的 `git` 操作无需额外配置即可经 `mihomo` 转发。系统与用户的 SSH 配置照常生效，`px` 仅在配置末尾追加 `Host *` 回退规则（`ProxyCommand` 设为 `px __connect`）；已配置 `ProxyCommand` 或 `ProxyJump` 的主机不受影响。

内置模板配置 `mihomo` 拒绝回环、私网、链路本地、组播地址及 `*.localhost`、`*.local` 域名，IPv6 仅放行 Tailscale 网段。若使用自定义模板，`px` 会向块格式的 `rules` 和 `dns.nameserver-policy` 自动注入 Tailscale 规则；无法自动注入时（如采用 YAML 流式语法），`px` 会在 stderr 输出需手动添加的规则。访问 `fd7a:` 网段须在模板中设置 `ipv6: true`；若配置了 `direct-nameserver`，还须设置 `direct-nameserver-follow-policy: true`，否则 `*.ts.net` 不会经 MagicDNS 解析。

## 本机 TCP

目标程序及其子进程可在 `127.0.0.1`、`::1` 和 `localhost` 上绑定（含端口 0）、监听、接受和发起 TCP 连接，适用于开发服务器、本地测试及本地回调工具。本地回环连接须直连：默认 `no_proxy` 已包含上述地址；不识别 `no_proxy` 的客户端会将请求发往 `mihomo`，并由内置模板规则拒绝。回环 UDP 仅在 Linux 命名空间模式下可用。

- **Linux 命名空间模式**：独立网络命名空间内仅有回环网卡，其上 TCP 不受限制（含绑定 `0.0.0.0`），不同内核版本行为一致。该命名空间与宿主机回环隔离：沙箱内无法访问宿主机回环服务，宿主机（如宿主机浏览器）也无法连接沙箱内监听的端口。
- **Linux 非命名空间模式**：仅允许绑定 `127.0.0.0/8` 和 `::1`；绑定 `0.0.0.0`、`::` 或局域网地址返回 `EACCES`（默认监听全地址的服务需显式指定 `127.0.0.1`，如 Node 的 `listen(port)`）。未调用 `bind` 直接 `listen` 时，自动监听在 `127.0.0.1` 或 `::1` 上。回环出站仅允许连接本地代理端口及沙箱内开启的监听端口，连接宿主机其他服务（数据库、其他代理等）返回 `ECONNREFUSED`；宿主机进程可连入沙箱监听端口。
- **macOS**：Seatbelt 网络规则仅区分“本机地址”（含 `0.0.0.0`、`::` 及各本机网卡地址），且不限制入站来源。因此目标程序可监听本机任意地址（绑定 `0.0.0.0` 时外部主机亦可连入），也可连接本机除 53 端口（DNS）外的所有 TCP 服务（如数据库及其他本地代理）。

Linux 上开启 `allow_tailscale` 时，沙箱仍可通过本机 Tailscale 地址访问宿主机服务。

macOS 上 `mihomo` 同样运行于 Seatbelt 沙箱内，除 `{{LISTEN_PORT}}` 指定的代理端口外禁止监听其他 TCP 端口，以防目标程序直连这些端口绕过代理。因此自定义模板中的 `external-controller`、`external-controller-tls`、`listeners`、`tunnels`、`socks-port` 和 `dns.listen` 在 macOS 上均无法开启额外 TCP 端口；Linux 上上述功能可正常启用，且与目标程序隔离。

## 工作方式

```
px（父进程，不进沙箱）
├─ mihomo                        监听宿主机 127.0.0.1:<port>
├─ bridge.sock → 127.0.0.1:<port>          仅 Linux 命名空间模式
├─ px __bridge                   在隔离网络内把 127.0.0.1:<port> 转发到 bridge.sock
└─ px __enter-sandbox            清洗环境 → 隔离 → nono → exec 目标程序
```

| | Linux（`linux_namespaces = true`） | Linux（关闭或系统不支持） | macOS |
|---|---|---|---|
| 网络 | 仅含回环网卡的独立网络命名空间 | Landlock 限制端口，seccomp 拦截并由 `px` 校验地址、代为执行连接/绑定/监听 | Seatbelt |
| 屏蔽程序 | 只读 bind mount 覆盖原文件，可拦截绝对路径调用 | 在 `PATH` 前端插入遮罩目录，无法拦截绝对路径调用 | Seatbelt `process-exec` |
| 宿主服务 | 以空文件或空目录遮罩 systemd、D-Bus 及 `mask_paths` | 拒绝连接上述路径的 Unix socket，普通文件仍可见 | Seatbelt 禁止 launchd 任务、LaunchServices 和 Apple Event |
| ssh | 挂载 `/etc/ssh` 副本并在 `ssh_config` 末尾追加回退规则；其 `Include` 引用的外部 root 属主文件一并替换为副本（避免在用户命名空间内映射为 `nobody` 而遭 `ssh` 拒绝） | 在 `PATH` 前端放置 `ssh`、`scp`、`sftp` 包装脚本，通过 `-F` 依次加载用户配置、系统配置与回退规则；未设置 `GIT_SSH_COMMAND` 和 `GIT_SSH` 时自动注入 `GIT_SSH_COMMAND` | 同左 |

系统不支持非特权命名空间时，Linux 自动回退至非命名空间模式，仅在 `PX_VERBOSE=1` 时输出提示。

任一隔离步骤失败时，目标程序均不会启动。`px` 同时阻断以下两类潜在泄漏路径：

- **代理组退化直连**：`mihomo` 解析节点链接失败时，`mihomo -t` 仍可能返回成功并将代理组退化为直连。`px` 在启动目标前校验代理组状态，检测到退化即报错退出；不支持该校验的旧版 `mihomo` 亦拒绝启动。
- **本地 DNS 解析服务**：沙箱阻断对 systemd-resolved、avahi、nscd 及 mDNSResponder socket 的访问，目标程序绕过代理直接发起的本地 DNS 查询会直接失败。

## 已知限制

- **宿主机本地服务转发：** systemd、D-Bus 和 `mask_paths` 以外的 Unix socket 在沙箱内仍可访问；若其中包含可执行命令的服务（如宿主机上的 tmux、nvim、Docker），目标程序可借其在沙箱外发起网络连接（无需使用的 socket 可加入 `mask_paths`）。macOS 上可连接的本机 TCP 服务（如 sshd）及沙箱外已建立的 SSH `ControlMaster` 复用连接同理。`px` 旨在防止程序自身直连漏出，不防御针对沙箱边界的蓄意逃逸。
- 依赖 D-Bus 会话总线的功能在沙箱内不可用（如通过 Secret Service 存取凭据）。
- 启动 `px` 前已打开并继承至子进程的 socket 文件描述符仍可继续通信，不受沙箱限制。
- 宿主机服务（如 D-Bus、systemd-resolved）重启并重建单文件 socket 后，运行中的 Linux 命名空间沙箱对该文件的 bind mount 遮罩会失效，重启 `px` 即可恢复；针对目录的遮罩不受影响。
- **Linux 非命名空间模式隔离强度较低：** 恶意程序可篡改临时目录中的配置并向 `mihomo` 发送 `SIGHUP` 使其切换为直连。由于套接字操作由 `px` 代为执行，多线程程序偶发收到 `EINTR`，连接阻塞期间 `Ctrl+Z` 可能延迟生效；5.19 以下内核中，连接期间高频接收信号的进程可能阻塞。禁用可跟踪性的程序（如设置 `PR_SET_DUMPABLE=0` 的 `ssh-agent`）无法发起网络连接、监听端口或使用 Unix socket。
- `deny_executables` 按目标文件生效：无法拦截复制后执行的新副本或既有硬链接，macOS 上重命名父目录后亦无法拦截；多命令共用的二进制文件（如 `busybox`）会使关联命令一并受阻。若目标文件已上锁，同目录的 `.px-orig.<文件名>` 会一并屏蔽（`mask_paths` 同理）。
- 不识别代理环境变量，或自带代理配置指向其他地址（如 `git` 的 `http.proxy`）的程序无法联网；macOS 上若指向本机其他代理端口，流量将经该代理出站。
- **`allow_tailscale` 开启时：** `100.64.0.0/10` 始终由宿主机直连（未安装 Tailscale 的环境中该网段常用于运营商级 NAT，此时应关闭该选项）。访问公开的 `*.ts.net` Funnel 站点同样直连并暴露真实源 IP。沙箱内程序可向 `100.100.100.100` 查询任意域名且不经过代理节点；不含 `.ts.net` 后缀的 MagicDNS 短主机名无法解析。
- **SSH 转发限制：** 命令行显式传入 `-F` 时 `ssh` 不读取系统配置，回退规则随之失效；仅在 `Match final` 中定义的 `ProxyCommand` 晚于回退规则匹配，不会生效。Linux 命名空间模式下，系统配置目录非 `/etc/ssh` 的 `ssh`（如 conda 内置版本）无法读取挂载的回退规则。默认 `unset_prefixes` 会剔除 `SSH_AUTH_SOCK`，沙箱内无法访问 `ssh-agent`；如需启用，可在 `[env]` 中调整：

  ```toml
  [env]
  keep = ["HOME", "USER", "LOGNAME", "PATH", "TERM", "SHELL", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "SSH_AUTH_SOCK"]
  unset_prefixes = ["LC_"]
  ```

- **SSH（Linux 非命名空间模式及 macOS）：** 按绝对路径直接调用 `ssh` 或覆盖 `PATH` 的程序会绕过包装脚本，直连将遭内核拒绝。自动注入的 `GIT_SSH_COMMAND` 优先级高于 `git` 的 `core.sshCommand`。系统配置通过 `Include` 引入的文件若再次使用相对路径 `Include`，`ssh` 将按用户配置相对 `~/.ssh` 解析。
- 沙箱内 `sudo` 等 setuid 程序无法提权（macOS 上的 `ps` 因含 setuid 位而无法启动）。Linux 沙箱内不支持运行 32 位 x86 程序，也不支持嵌套 `bwrap` 等用户命名空间沙箱；macOS Seatbelt 不支持嵌套，既不能在其他沙箱内运行 `px`，也不能在沙箱内调用 `sandbox-exec`。
- macOS 上可通过 `unsandboxed_executables` 放行 `/bin/ps`、`/usr/bin/top` 等在 Seatbelt 沙箱内无法启动的程序（可全局配置，也可按目标覆盖）。程序的路径链（含中间软链接及各级父目录）须属于 `root` 且对组和其他用户不可写，否则 `px` 拒绝启动；`deny_executables` 优先级更高。放行的程序及其全部子进程均在 Seatbelt 沙箱外运行，不受网络与进程隔离约束，因此仅适用于不联网且不执行外部命令的只读系统工具，切勿填入 `sudo`、`crontab`、`traceroute` 或解释器。Linux 上该选项仅校验路径格式，运行时忽略。
- 目标程序遗留的后台子进程不会随 `px` 退出，但仍受沙箱限制而无法联网。
- Linux 需内核支持 Landlock（5.13 及以上）。
- `px` 进程收到 `SIGKILL` 时会遗留权限为 `0700` 的临时目录（若在启动瞬间终止，目录内可能仍含节点链接）；macOS 上 `mihomo` 与目标进程亦不会自动退出，需手动终止。
- `px __locked` 仅能向内核确认进程受沙箱约束，无法区分沙箱归属。Linux 上同时启用 `no_new_privs` 与 seccomp 过滤器的进程（如配置了 `NoNewPrivileges` 与 `SystemCallFilter` 的 systemd 服务），以及 macOS 上启用 Seatbelt 的进程（如 App Sandbox 应用），直接调用已锁程序均会获放行。
- 文件锁仅拦截锁桩所在路径的调用；其他目录中的硬链接（`px lock` 与 `px doctor` 会提示数量）、`.px-orig.<文件名>` 本身、同一程序的其他安装副本，以及版本管理器中未激活的其他版本均不受拦截。反之，若多命令程序仅通过单个改名软链接暴露（如仅含一个 shim 的 `mise`），`px` 无法识别多命令共用，会直接锁定该程序本体（加锁前可通过 `px doctor` 的 `real_bin` 核对）。
- 经锁桩执行时（macOS、Linux 非命名空间模式，或沙箱内再调用的其他已锁程序），内核记录的可执行路径（如 `/proc/self/exe`）与脚本 `$0` 均为 `.px-orig.<文件名>`，仅二进制程序的 `argv[0]` 保持原路径；依赖 `$0` 分发逻辑的脚本或将自身路径写入配置的功能会受影响。Linux 命名空间模式下，主目标的原路径与 `.px-orig.<文件名>` 均以只读方式挂载，沙箱内无法自我更新（其他已锁程序及外部硬链接无此挂载）。
- macOS 内核不支持以脚本充当 `#!` 解释器，脚本首行不能直接指定已锁程序的路径（直接 `execve` 报 `Exec format error`，shell、`execvp` 与 `px` 则会回退至 `/bin/sh` 执行脚本）。应改用 `#!/usr/bin/env <命令>`，或对该解释器禁用文件锁；Linux 无此限制。
- 解析版本管理器 shim 时（`px sync`、`px lock`、`px unlock`、`px doctor` 及启动目标前），`px` 会在独立沙箱内运行 `<管理器> which <命令>`（单次解析合计限时 5 秒；`px sync` 的全部目标共用 5 秒，`px lock` 未处理的其余目标同理）。探测沙箱禁止网络与 Unix socket 通信、Linux 跨进程跟踪与内存读写，以及 macOS 的 launchd、LaunchServices 与 Apple Event 调用（无法施加沙箱时拒绝执行），但仍保留文件系统读写与发送信号权限。
- Bash 5.1 之前（如 macOS 自带的 3.2），`px init` 注册的钩子先于既有 `PROMPT_COMMAND` 执行；若后续提示符命令再次修改 `PATH`，仍可能将其他目录置于影子目录之前。

## 测试

```sh
cargo test
```

测试套件使用内置的模拟 `mihomo` 与 `curl`（供 `install.sh` 测试使用），无需外部网络。CI 在 Linux 与 macOS 上对每个 PR 及 `main` 分支运行 `cargo fmt --all -- --check`、`cargo clippy --all-targets -- -D warnings` 和 `cargo test`。

## 发版

1. 修改 `Cargo.toml` 中的 `version`，运行 `cargo check` 同步 `Cargo.lock`，提交。
2. 打标签并推送：`git tag v<version> && git push origin v<version>`。

Release 工作流核对标签与 `Cargo.toml` 版本一致后，构建 `x86_64`、`aarch64` 架构的 Linux（musl 静态链接）与 macOS 产物，打包为 `px-<tag>-<target>.tar.gz`，连同 `SHA256SUMS` 发布至 GitHub Release。`install.sh` 默认安装最新正式版；名称含 `-` 的标签（如 `v0.4.0-rc.1`）发布为预发布版，需通过 `--version` 指定安装。

## 许可

MIT，见 [`LICENSE`](LICENSE)。
