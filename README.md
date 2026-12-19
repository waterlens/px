# px

按需拉起本地 `mihomo`，把一个程序及其全部子进程的流量导入指定节点，并由内核拒绝其他出站连接。支持 Linux 和 macOS。

只隔离网络和指定的可执行文件，不隔离文件系统。

## 安装

```sh
curl -fsSL https://raw.githubusercontent.com/waterlens/px/main/install.sh | sh
```

脚本按系统和架构下载最新的 Release（Linux 为 musl 静态链接版），校验 `SHA256SUMS` 后把 `px` 装到 `${PX_INSTALL_DIR:-$HOME/.local/bin}`。再次运行即升级，正在运行的 px 不受影响。

```sh
curl -fsSL https://raw.githubusercontent.com/waterlens/px/main/install.sh | sh -s -- --version v0.3.0
./install.sh --local   # 在源码目录中用 cargo build --release --locked 构建并安装，需要 Rust 1.95 起
```

从 fork 安装时用 `--repo <owner>/<repo>` 或 `PX_REPO` 指定仓库。仓库为私有时无法匿名下载，请克隆后用 `--local`。

配置目录是 `${XDG_CONFIG_HOME:-$HOME/.config}/px/`。其中缺少 `config.toml` 或 `mihomo.yaml.tmpl` 时，脚本复制示例并设为 `0600`（节点链接含有凭据）；已有的文件，包括软链接，一律不动。之后把 `config.toml` 中的示例节点换成自己的。

`--link mytool,other` 在 `px` 旁边创建这两个指向它的软链接，分别使用 `[targets.mytool]` 和 `[targets.other]`。同名的真实程序已经在那里时，脚本拒绝覆盖，也不做其他改动：先把它移到别处，把对应 target 的 `bin` 设为新路径，再重新运行。

卸载：先去掉配置中的 `lock = true` 并运行 `px unlock` 还原已锁程序，再删除 `px`、指向 px 的软链接、配置目录和数据目录 `${XDG_DATA_HOME:-$HOME/.local/share}/px/`，并去掉 shell 启动文件中的 `px init`。px 已删而程序未还原时，锁桩找不到 px，以 127 退出：把同目录的 `.px-orig.<文件名>` 改回原名即可。

`mihomo` 依次从 `PATH` 和 `~/.local/bin/mihomo` 查找。都没有时，从 GitHub 下载最新版到后者（需要 `curl` 和 `gzip`）。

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

`--url` 的内容会出现在 `ps` 中，临时节点建议改用 `PX_URL`。

`PX_CONFIG` 指定配置文件，默认为 `${XDG_CONFIG_HOME:-$HOME/.config}/px/config.toml`（`XDG_CONFIG_HOME` 为空或相对路径时忽略）。`PX_VERBOSE=1` 在 stderr 输出调试信息。px 自身的输出只写 stderr（`--help`、`--version`、`px init` 脚本和 `px doctor` 报告除外）。

退出码与目标程序一致；目标被信号终止时，px 也以同一信号结束。px 自身出错（含未知的目标名或节点名）返回 1，用法错误 2，程序不可执行 126，找不到程序 127。

全部配置项见 [`config.example.toml`](config.example.toml)，内置模板见 [`assets/mihomo.yaml.tmpl`](assets/mihomo.yaml.tmpl)。自定义模板须把 `{{LISTEN_PORT}}` 用于 `mixed-port`、`port` 或 `socks-port`；写在 `listeners:` 里时 px 无法确认端口归属，会拒绝启动。只有 `socks-port` 时 `allow_ssh` 不能用，因为 ssh 经 HTTP `CONNECT` 连接。

### 影子目录

影子目录为 `${XDG_DATA_HOME:-$HOME/.local/share}/px/bin`（`XDG_DATA_HOME` 为空或相对路径时忽略）。`px sync` 在其中为每个 `shadow = true`（默认）的目标建立指向 px 的同名软链接，并清理多余软链接。目标名处已有普通文件或目录时保留不动，建完其余软链接后报错并以 1 退出。软链接指向 `PATH` 中的当前 px（两个环境的 `PATH` 中 px 写法不同时会来回改写）；`PATH` 中没有 px 时指向 px 自身，已指向当前 px 的软链接则保持不动。px 换了位置后重新运行 `px sync`；锁桩中也记着 px 的路径，`lock = true` 的目标在下次启动或 `px lock` 时更新，其他已锁目标须运行 `px lock <目标>`。

`px init <shell>` 输出一段脚本，立即将影子目录置于 `PATH` 首位，并在每次显示提示符前检查：若 nvm、conda、direnv、`brew shellenv` 等把其他目录插到前面，就将影子目录移回首位并去重。检查只用 shell 内置命令，不改变上一条命令的退出码。加在 shell 启动文件末尾：

```sh
eval "$(px init bash)"   # ~/.bashrc（macOS 的终端读 ~/.bash_profile）
eval "$(px init zsh)"    # ~/.zshrc
px init fish | source    # ~/.config/fish/config.fish
```

放在末尾，是因为 zsh、fish 与 bash（5.1 起）按注册顺序运行提示符钩子，px 的钩子须排在其他修改 `PATH` 的钩子之后。不用影子目录时，也可以手动建软链接（`ln -s "$(command -v px)" ~/.local/bin/mytool`，或安装时加 `--link mytool`），放进 `PATH` 中排在真实程序之前的目录。只经 `PX_TARGET` 调用、不需要软链接的目标，设 `shadow = false`。

### 文件锁

影子目录只管 `PATH` 查找。脚本、定时任务或桌面快捷方式按绝对路径运行程序时会绕过影子目录，此时可给目标设 `lock = true` 并运行 `px lock`。

`px lock` 先执行 `px sync`，再处理每个 `lock = true` 的目标：解析 `bin` 并顺着软链接找到真实程序，先在同目录建硬链接 `.px-orig.<文件名>`，再用原子交换把原路径换成锁桩。这样原路径始终存在，交换瞬间恰巧装上的新版本也不会丢失；原文件的 inode、权限、签名和文件名后缀均不变，指向原路径的入口软链接也保持原样。锁桩沿用原程序权限并加上执行位，内容共三行：

```sh
#!/bin/sh
# px-lock-v1
exec '/home/user/.local/bin/px' __locked '/opt/mytool/bin/mytool' '/opt/mytool/bin/.px-orig.mytool' "$@"
```

`px __locked` 向内核核实当前进程处于沙箱中（Linux 检查 `no_new_privs` 与 seccomp 过滤器，macOS 检查 Seatbelt 配置），不看 `PX_SANDBOX_ACTIVE` 等环境变量。核实通过才执行 `.px-orig.<文件名>`，否则说明原因并以 126 退出。因此在沙箱外直接运行已锁程序会被拒绝，经 px 启动则照常运行。

Linux 命名空间模式下，px 在沙箱内将目标的 `.px-orig.<文件名>` 只读挂载回原路径盖住锁桩，`.px-orig.<文件名>` 本身也设为只读；目标在原路径看到的就是原程序，也不能经这两个路径改动它。Linux 不使用命名空间时，以及在 macOS 上，没有挂载命名空间，沙箱内直接运行锁桩，由锁桩以原路径为 `argv[0]` 执行 `.px-orig.<文件名>`。目标再调用的其他已锁程序，在各种模式下都经各自的锁桩运行。

包管理器升级时会用新版本覆盖锁桩。每次经 px 启动 `lock = true` 的目标前，以及运行 `px lock` 时，px 都会检查目标文件：若已被新版本覆盖，就把新版本换到 `.px-orig.<文件名>`，删去旧版本并写回锁桩；若锁桩所指的 px 已不存在或非当前运行的 px，也会重写锁桩。若锁桩仍指向当前 px，只是路径写法与当前 `PATH` 所得不同（如定时任务中的 `PATH`），则保持不动。

`px lock <目标>...` 只锁指定目标，设了 `lock = false` 也会上锁。`px unlock <目标>...` 将指定目标移回原处；不带参数时，还原配置文件与 `${XDG_DATA_HOME:-$HOME/.local/share}/px/locks/locks.json` 记录中所有上锁文件，包括已从配置删去的目标。`lock = true` 的目标解锁后，下次经 px 启动时又会上锁，要保持解锁须先改为 `lock = false`。原路径上已是新版本时，`px unlock` 保留新版本，只删旧的 `.px-orig.<文件名>`。原路径被删、只剩 `.px-orig.<文件名>` 时，`px unlock` 将程序移回原处，`px lock` 则保留不动；仅当同一目标已在另一路径锁好（运行 `px lock` 或启动时），且记录中的旧路径已不存在或变为软链接、目录（如每个版本装为不同文件），px 才会清理旧处的 `.px-orig.<文件名>` 并输出提示。

以下文件不上锁，`px lock` 仅给出警告，退出码仍为 0；启动时照常运行，只受影子目录保护：

- macOS 应用包（`*.app/Contents/`）内的文件。
- 属于其他用户的文件（如 `/usr/bin` 下的程序）。
- 所在目录不可写或位于只读文件系统的文件（如 `/nix/store`）。
- 路径非合法 UTF-8 的文件。
- 多命令共用的文件：从入口顺着软链接到真实程序，途经各处所在的目录中（忽略 `.` 开头的隐藏项，以及与途经各处同名的项），另有同一文件的可执行硬链接或软链接，或内容相同的可执行 `#!` 脚本（64 KiB 以内）。例如 `bin/python3 -> ../lib/python3 -> python3.12` 可以上锁，若 `lib/` 下还有 `python -> python3.12` 则跳过。其他目录中的硬链接（如包管理器缓存）不妨碍上锁，但不受保护，见“已知限制”。

版本管理器的 shim 属于这类共用文件。遇到 shim 时，px 找出对应的版本管理器（脚本取 `exec` 后的绝对路径，二进制 shim 按常见目录布局查找），运行 `<管理器> which <命令>` 找到真实程序并上锁，shim 本身不动；解析不出独立的真实程序时跳过。只锁当时选中的版本：切换版本后，或在指定了其他版本的目录中（如有 `.python-version`），shim 运行的是未上锁的版本；经 px 启动 `lock = true` 的目标时，当时选中的版本也会锁上。

只经一个改了名的软链接调用的多命令程序（如只有一个 shim 的 mise），px 看不出它被共用，会把它本身锁上，此后在沙箱外直接运行它（如 `mise install`）都会被拒绝。`px lock` 之前，先看 `px doctor` 的 `real_bin` 一行指向的是不是目标程序本身。

### 自检

`px doctor` 向 stdout 输出自检报告，每项标为 `OK`、`WARN`、`FAIL`、`OFF` 或 `NONE`；有 `FAIL` 时退出码为 1。自检不改动文件，也不下载 mihomo，仅在解析 shim 时运行版本管理器。

全局检查配置文件（无法读取或解析为 `FAIL`；默认位置没有该文件，或含 `[nodes]` 且同组、其他用户有权限为 `WARN`）、影子目录是否排在 `PATH` 首位、能否找到 mihomo、沙箱模式（Linux 上命名空间不可用或在沙箱内运行为 `WARN`，macOS 上在沙箱内运行为 `FAIL`），以及 `allow_ssh` 与 `allow_tailscale`。随后逐个检查目标：`PATH` 中命中的首项是否为影子目录内指向当前 px 的软链接（未命中或为其他程序报 `FAIL`，不在影子目录或指向另一处 px 报 `WARN`）、`bin` 解析到的真实程序、文件锁状态（`lock = true` 而未锁上，或锁桩与 `.px-orig.<文件名>` 缺了一个，报 `FAIL`；不能上锁报 `WARN`，影子目录也不起作用时报 `FAIL`；锁桩所指的 px 已不存在或非当前 px 时报 `WARN`，设了 `lock = false` 不会自动更新则报 `FAIL`），以及 `PATH` 中的其他同名程序。

## Tailscale 与 ssh

`allow_tailscale` 和 `allow_ssh` 默认开启，可以全局设置，也可以在 `[targets.<name>]` 中设置，后者优先；`px -- <命令>` 用全局设置。

- `allow_tailscale`：mihomo 直连 `100.64.0.0/10`、`fd7a:115c:a1e0::/48` 和 `*.ts.net`，`*.ts.net` 由 `100.100.100.100`（MagicDNS）解析。`no_proxy` 中与这些地址重叠的条目会被去掉，让程序把这些连接也交给 mihomo。
- `allow_ssh`：沙箱内的 ssh、scp、sftp 和走 ssh 的 git 不用任何设置即经过 mihomo。系统和用户的 ssh 配置照常生效，px 只在最后追加一个兜底的 `Host *`，其 `ProxyCommand` 是 `px __connect`；已有 `ProxyCommand` 或 `ProxyJump` 的主机不受影响。

内置模板让 mihomo 拒绝回环、私网、链路本地和组播地址，以及 `*.localhost` 和 `*.local`；IPv6 只放行 Tailscale 网段。自定义模板中块格式的 `rules` 和 `dns.nameserver-policy` 由 px 自动补上 Tailscale 的部分，补不上时（如流式写法）px 在 stderr 列出要手动添加的内容。要访问 `fd7a:` 开头的地址，模板须设 `ipv6: true`；设置了 `direct-nameserver` 时还须设 `direct-nameserver-follow-policy: true`，否则 `*.ts.net` 不经 MagicDNS 解析。

## 本机 TCP

目标程序及其子进程可以在 `127.0.0.1`、`::1` 和 `localhost` 上绑定（含端口 0）、监听、接受和发起 TCP 连接，开发服务器、测试和需要本地回调的工具都能用。这些连接须绕过代理：默认的 `no_proxy` 已包含这三个地址，不认 `no_proxy` 的客户端会把请求交给 mihomo，被内置模板的规则拒绝。UDP 只在 Linux 命名空间模式下能用于回环。

- **Linux 命名空间模式**：命名空间里只有回环，其中的 TCP 不受限制，绑定 `0.0.0.0` 也可以，新旧内核表现相同。宿主机回环上的服务在这里不存在，宿主机也连不到这里的监听：沙箱内启动的开发服务器，宿主机上的浏览器打不开。
- **Linux 不使用命名空间时**：只能绑定 `127.0.0.0/8` 和 `::1`。`0.0.0.0`、`::`、局域网地址等网络能连到的地址返回 `EACCES`（permission denied），所以默认监听所有地址的服务要指定 `127.0.0.1`，例如 Node 的 `listen(port)`。不 `bind` 直接 `listen` 时，端口开在 `127.0.0.1` 或 `::1` 上。回环上只能连接代理和沙箱内打开的监听，宿主机的其他服务（数据库、其他代理等）返回 `ECONNREFUSED`。宿主机的进程可以连入。
- **macOS**：Seatbelt 只分得出“本机”，即本机的所有地址，包括 `0.0.0.0` 和 `::`，也不检查连入的是谁。因此目标程序可以监听本机所有地址，绑定 `0.0.0.0` 时网络上的机器也能连入；也能连接本机除 53 端口（DNS）以外的所有 TCP 服务，如数据库和其他代理。

Linux 上，`allow_tailscale` 开启时宿主机的服务仍可经本机的 Tailscale 地址访问。

macOS 上 mihomo 也在 Seatbelt 中运行，除代理端口外不能监听 TCP，否则目标程序能连上这些端口、绕过节点。因此自定义模板中的 `external-controller`、`external-controller-tls`、`listeners`、`tunnels`、`socks-port` 和 `dns.listen` 在 macOS 上都开不了 TCP 端口（填 `{{LISTEN_PORT}}` 的那一项除外）。Linux 上它们照常可用，目标程序连不到。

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
| 网络 | 只有回环的网络命名空间 | Landlock 限端口，seccomp 逐个核对地址，连接、绑定和监听由 px 代为执行 | Seatbelt |
| 屏蔽程序 | 只读 bind mount，绝对路径也拦得住 | 只在 `PATH` 前放遮罩，绝对路径拦不住 | Seatbelt `process-exec` |
| 宿主服务 | 用空文件或空目录遮罩 systemd、D-Bus 和 `mask_paths` | 拒绝连接同一批 socket，普通文件仍可见 | Seatbelt 禁止 launchd 任务、LaunchServices 和 Apple Event |
| ssh | `/etc/ssh` 的副本挂载到原处，兜底加在 `ssh_config` 末尾；它 Include 的、在别处属于 root 的文件也换成副本，否则在命名空间中属于 `nobody`，被 ssh 拒绝 | `PATH` 最前放 ssh、scp、sftp 的包装脚本，用 `-F` 传入先含用户配置、再含系统配置、最后是兜底的配置文件；没有 `GIT_SSH_COMMAND` 和 `GIT_SSH` 时设置 `GIT_SSH_COMMAND` | 同左 |

系统不支持非特权命名空间时，Linux 自动使用第二种方式，仅在 `PX_VERBOSE=1` 时提示。

任何一步隔离失败，目标程序都不会启动。两个容易漏掉的出口也已堵上：

- **节点不可用时的直连**：mihomo 解析不了节点链接时，`mihomo -t` 仍报成功，代理组却退化为直连。px 在启动目标前检查代理组，发现退化就报错退出；过旧、无法检查的 mihomo 同样拒绝使用。
- **本地 DNS**：目标访问不到 systemd-resolved、avahi、nscd 和 mDNSResponder 的 socket，程序自己发起的本地域名解析会直接失败。

## 已知限制

- **可以请沙箱外的程序代劳。** systemd、D-Bus 和 `mask_paths` 之外的 Unix socket 仍然可用，其中能执行命令的服务，例如沙箱外的 tmux、nvim、Docker，会让程序在沙箱外联网。不需要的可以加进 `mask_paths`。macOS 上能连接的本机 TCP 服务也是这样，例如 sshd。沙箱外已经打开的 ssh `ControlMaster` 连接同样会被复用，不经过代理。px 防的是程序自己绕过代理，不防蓄意逃逸。
- 依赖 D-Bus 会话总线的功能在沙箱内不可用，例如通过 Secret Service 保存密码。
- 启动 px 时已经打开、并由它继承的 socket 仍然可用，不受限制。
- 宿主服务重启并重建 socket 文件后（如 D-Bus、systemd-resolved），正在运行的沙箱会失去对该文件的遮罩，重新启动 px 即可恢复。被遮罩的目录不受影响。
- **Linux 不使用命名空间时更弱。** 蓄意的程序可以改写临时目录里的配置并向 mihomo 发 `SIGHUP`，使其改为直连。连接由 px 代为建立，因此多线程程序偶尔会收到 `EINTR`，有连接卡住时 Ctrl+Z 也可能停不下来；5.19 之前的内核上，连接时频繁收到信号的程序可能卡住。禁止他人跟踪自己的程序（如 ssh-agent）不能连接和监听，Unix socket 也不行。
- `deny_executables` 按文件屏蔽：复制一份再执行拦不住，事先存在的硬链接也拦不住；macOS 上给程序所在的目录改名后同样拦不住；如果该文件由多个命令共用（如 busybox），这些命令会一起被屏蔽。被屏蔽的程序已上锁时，其 `.px-orig.<文件名>` 一并屏蔽，`mask_paths` 同理。
- 不认代理变量、或自带代理配置指向别处（如 git 的 `http.proxy`）的程序无法联网；macOS 上指向本机的另一个代理时，经那个代理联网。
- **`allow_tailscale` 开启时：** `100.64.0.0/10` 总由宿主机直连，没有 Tailscale 时这一段属于运营商 NAT 等网络，此时应关闭该开关。`*.ts.net` 下公开的 Funnel 站点也是直连，对方看到的是真实 IP。`100.100.100.100` 可以替程序解析任何域名，这些查询不经过节点。不带 `.ts.net` 的 MagicDNS 短名无法解析。
- **ssh：** 命令行自带 `-F` 时 ssh 不读系统配置，兜底随之失效。只在 `Match final` 中设置的 `ProxyCommand` 晚于兜底，不起作用。Linux 命名空间模式下，配置目录不是 `/etc/ssh` 的 ssh（如 conda 自带的）拿不到兜底。默认的 `unset_prefixes` 去掉了 `SSH_AUTH_SOCK`，沙箱内用不了 ssh-agent；需要时把 `[env]` 中这两项改为：

  ```toml
  [env]
  keep = ["HOME", "USER", "LOGNAME", "PATH", "TERM", "SHELL", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "SSH_AUTH_SOCK"]
  unset_prefixes = ["LC_"]
  ```

- **ssh，Linux 不使用命名空间时和 macOS 上：** 用绝对路径调用 ssh 或重设 `PATH` 的程序拿不到兜底，连接会被拒绝。`GIT_SSH_COMMAND` 优先于 git 的 `core.sshCommand`。系统配置 Include 的文件里再用相对路径 Include 时，ssh 会到 `~/.ssh` 下找。
- 沙箱内 `sudo` 等 setuid 程序不能提权（macOS 上包括 `ps`，无法启动）；Linux 上不能运行 32 位 x86 程序，也不能再嵌套 bwrap 一类的沙箱。macOS 的沙箱不能嵌套：px 不能在别的沙箱里启动，沙箱内也用不了 `sandbox-exec`。
- 目标留在后台的子进程不会随 px 结束，但已经没有网络。
- 需要内核支持 Landlock（5.13 起）。
- px 被 `SIGKILL` 时会留下一个仅本人可读的临时目录，如果恰好在启动的一瞬间，其中还有节点链接；macOS 上 mihomo 和目标程序也会继续运行，需要手动结束。
- **锁桩认的是沙箱，不是 px。** 内核只能确认进程受沙箱限制，无法区分沙箱由谁建立：Linux 上同时启用 `no_new_privs` 和 seccomp 过滤器的进程（如设了 `NoNewPrivileges` 与 `SystemCallFilter` 的 systemd 服务），以及 macOS 上带 Seatbelt 配置的进程（如 App Sandbox 应用），直接运行已锁程序都会放行。
- **锁只管锁桩所在的路径。** 同一文件在其他目录中的硬链接（`px lock` 和 `px doctor` 会报出个数）、`.px-orig.<文件名>` 本身，以及同一程序的其他安装，按各自路径直接运行都不经锁桩，也不进沙箱。
- 经锁桩运行时（Linux 不使用命名空间时和 macOS 上的目标，以及各种模式下目标再调用的其他已锁程序），程序读到的自身路径（如 `/proc/self/exe`）和脚本的 `$0` 都是 `.px-orig.<文件名>`，只有 `argv[0]` 是原路径。按自身路径找同目录文件的程序不受影响，按 `$0` 文件名决定行为的脚本则会出错；程序把自身路径写进别处（如自启动项、服务配置）时，写下的也是 `.px-orig.<文件名>`。
- Linux 命名空间模式下，px 所启动目标的原路径与 `.px-orig.<文件名>` 在沙箱内均为只读挂载点，不能改写、删除或替换，目标在沙箱内自我更新会失败。目标再调用的其他已锁程序没有这层挂载，同一文件在其他目录中的硬链接也不受此保护。
- macOS 上，已锁程序不能作 `#!` 解释器：首行按绝对路径写它的脚本不会由它执行。直接 `execve`（如 Python 的 `os.execv`）报 `Exec format error`；shell、`execvp` 和 px 则改用 `/bin/sh` 执行脚本内容。改用 `#!/usr/bin/env <命令>`，或不锁该程序。Linux 无此限制。
- 解析版本管理器 shim 时，`px lock`、`px unlock`、`px doctor` 以及每次启动 `lock = true` 的目标前，都会运行 `<管理器> which <命令>`（设 `lock = false` 后启动时不再运行）。由于检出的管理器可能正是目标程序本身（如 shim 直接 `exec` 真实程序），该命令放在独立沙箱内执行：不能联网或连接 Unix socket，Linux 上也不能跟踪其他进程或读写其内存，macOS 上还不能经 launchd、LaunchServices 或 Apple Event 启动程序；无法施加沙箱时拒绝运行。不过该进程仍能读写文件（如修改 shell 启动文件），也能向其他进程发信号。执行时 `PATH` 会去掉影子目录及该命令指向 px 的目录，标准输入为空，除标准输出管道外不继承 px 的文件描述符，每次运行完连同其进程组一并结束。一次解析中各管理器合计最多运行 5 秒，到时未返回的被终止，启动时遇到这种情况会给出警告。
- 已锁路径若换成了锁桩以外的内容（无论是文件还是软链接），都按新版本处理：`px lock` 与下次启动会重新上锁（软链接则锁其指向的文件）并删去旧的 `.px-orig.<文件名>`，`px unlock` 则保留新内容、只删旧的 `.px-orig.<文件名>`。文件系统不支持原子交换时（如 NFS、SMB；Linux 为 `renameat2` 的 `RENAME_EXCHANGE`，macOS 为 `renamex_np` 的 `RENAME_SWAP`），与 `px lock`、`px unlock` 恰好同时装上的新版本仍可能被旧版本覆盖；若也不支持硬链接（如 exFAT），上锁时原路径还会有一瞬间不存在。
- bash 5.1 之前（如 macOS 自带的 3.2），`px init` 的钩子排在已有提示符命令之前；其后运行的提示符命令若再修改 `PATH`，仍会把其他目录排到影子目录前面。

## 测试

```sh
cargo test
```

测试用内置的假 `mihomo` 和假的 `curl`（用于 `install.sh`），不需要外网。CI 对每个 PR 和 `main` 在 Linux 与 macOS 上运行 `cargo fmt --all -- --check`、`cargo clippy --all-targets -- -D warnings` 和 `cargo test`。

## 发版

1. 修改 `Cargo.toml` 中的 `version`，运行 `cargo check` 同步 `Cargo.lock`，提交。
2. 打标签并推送：`git tag v<version> && git push origin v<version>`。

Release 工作流先核对标签与 `Cargo.toml` 的版本，再构建 `x86_64`、`aarch64` 两种架构的 Linux（musl 静态链接）和 macOS 版本，每个打包为 `px-<tag>-<target>.tar.gz`，连同 `SHA256SUMS` 发布到 GitHub Release。`install.sh` 默认安装最新的 Release；带 `-` 的标签（如 `v0.4.0-rc.1`）发布为预发布版，只能用 `--version` 安装。

## 许可

MIT，见 [`LICENSE`](LICENSE)。
