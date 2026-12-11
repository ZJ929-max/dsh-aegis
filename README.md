# dsh-aegis

> **English:** A permission gate for DeepSeek Harness plugins: capabilities are granted, not assumed.

DSH 插件权限模型补齐（Aegis）：第三方插件默认进入零权限 Native Cell，所有敏感操作由 Broker 在运行时向用户申请，不修改插件源码。加载门是启动前的 preflight；运行中 plugin-manager/HMR 由 B 路线 guard 事后 disable 并审计 `guard-disabled`，但条目已经 import——这个 fail-open 窗口已在 `docs/reviews/SEC-REVIEW.md` 明确记录，不对外宣称运行时不可绕过。

## 安装

当前仓库**尚未发布 tag/release**；本地开发先用 staging：

```powershell
node scripts/deploy-dev.ps1 -Profile aegis-stage
dsh --profile aegis-stage --no-open --port 0
```

发布后的安装命令：

```powershell
dsh plugin --profile desktop add github:ZJ929-max/dsh-aegis#v0.2.1
```

然后确保 profile 的 `dsh.profile.bundles` 含 `dsh-aegis`，或 profile patch 里插入 `aegis-bootstrap`（见 `docs/ARCHITECTURE.md`）。重启 DSH。

安装后（`aegis` 不一定在 PATH，用 `node bin/aegis.mjs` 亦可）：

```powershell
aegis scan
aegis check
aegis doctor
aegis external backends
```

## 这个包包含什么

- `lib/`：能力表、策略库、审计链、profile 解析、加载门、审批队列/UI。
- `bootstrap/`：DSH 侧 Broker + 零权限 Cell host + 测试用插件。
- `bin/aegis.mjs`：CLI。
- `test/`：17 个测试文件（119 项），含 scope 逃逸、Cell 启动门、state server 鉴权、网络封禁。
- `cordis.patch.yml`：bundle 插入 `dsh-aegis/plugin`。
- `locale/` + `docs/DETAIL.md`：Plugins 详情页用的插件说明（页内不提供批准按钮）。

## 安全边界

- Aegis 是 DSH 的插件层，不装服务/驱动、不改注册表/防火墙、不建计划任务。
- Cell 是 DSH 子进程，父进程退出即自退；禁用/卸载后无驻留。
- Cell 启动前按包名 + 内容哈希查 policy：`deny`、无记录、hash/version 不匹配都不 fork；`pluginId` 由包名派生，不接受 cells.json 自由字符串。
- Node 的 `--permission` 不拦 `net.connect`，所以 Cell 在模块边界封 `net/http/https/tls/dgram/http2/dns/WebSocket` 和 `net.Socket.prototype.connect`；网络只能走 fetch shim → Broker。具名 `dns.lookup` 回调走 C++ getaddrinfo，仍是残余风险。
- state server 的 `/state`、`/url`、`/healthz`、`/` 全部要求 token；token 只出现在启动日志与 `~/.dsh/aegis/runtime/state-<pid>.json`（0600）。
- `native`/addon/`process.binding` 仍可能绕过；高风险管理需要 OS 沙盒（Phase 4）。

## 审批页

```powershell
aegis ui --open                 # 本地起审批 UI 并打开浏览器
aegis doctor --profile desktop  # 末尾输出 ENFORCEMENT: ACTIVE/INACTIVE
aegis external backends         # detected / verified / unavailable
aegis external verify-sandbox --timeout-seconds 180  # 一次性 canary，可能较慢
```

DSH 内加载时，token 在 `[aegis] state server token: ...` 日志行，或 `~/.dsh/aegis/runtime/state-<pid>.json`。

## 开发

```powershell
npm test                        # 17 个测试文件顺序执行
node scripts/deploy-dev.ps1 -Profile aegis-stage -Check
node scripts/verify-install.mjs --profile aegis-stage
```

License: MIT.
