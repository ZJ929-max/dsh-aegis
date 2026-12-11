# Aegis 架构

## 目标

Cell 内的第三方插件默认零权限运行；敏感操作在运行时向用户申请；不修改插件源码；没有版本/兼容豁免。

加载门是**启动前的 preflight**（CLI 改写 profile bundles / managed disables），不是运行时拦截：DSH 的 loader hook 最早也在插件 `import()` 之后，应用内 plugin-manager/HMR 仍存在 fail-open 窗口。详见 `docs/reviews/ARCH-REVIEW.md` §1.4。

## 层

1. **加载门（preflight）**：解析 profile 的 bundles 与 bundle patch insert；未批准的 bundle drop，未批准的 insert 在 cordis.patch.yml 写 managed disable。**不 disable 自己的 `aegis-bootstrap`**（自举，不是版本豁免）。
1b. **运行时 guard（B 路线）**：监听 `plugin-manager/changed`，对未批准第三方条目调用 `entry.update({disabled: true})` 并审计 `guard-disabled`。这是 fail-open 事后止损（条目已经 import），不是 import 前拦截；写回 patch 尚未实现。
2. **Native Cell**：第三方插件在 fork 的 Node 子进程里跑，`--permission` 只允许读自身目录；env 最小化。
3. **Cell 启动门**：fork 前按包名 + contentHash + version 查 policy；deny/无记录/hash 不匹配/身份不符都不 fork，写审计 `cell-refused`。
4. **Shim**：fetch、fs.promises.readFile/writeFile、回调 fs 转成 capability 请求；Broker 执行真实 I/O。
5. **Broker**：策略/审计/动态申请；fs.read/fs.write/net 由 Broker 执行；push 到 pending，等待用户决定（once/session/always）。
6. **审批 UI/CLI**：`aegis pending/approve/deny/ui`；state server 全部端点要求 token；token 只进启动日志与 `~/.dsh/aegis/runtime/state-<pid>.json`（0600）。
7. **策略**：内容哈希绑定；无 group；无版本分支；confused deputy 按调用者插件判定；scope 对 fs 用 realpath + `path.relative` 根内判定，对 net 用 URL origin + 路径段。policy 链用 HMAC（key 0600）签名，审计链有截断 anchor；旧 policy 链在下一次 save 时升级。

## 能力

fs.read, fs.write, net, exec, env, native, dynamic, tools, services, sessions, schedule, desktop, clipboard.

## 已知残余风险

- 不改 DSH 就没有对任意已安装 bundle 的运行时 fail-closed；当前保证只到“启动前 preflight + Cell 启动门”。
- 具名 `dns.lookup` 回调走 C++ getaddrinfo，JS 层拦不住（可解析，不能建立 TCP/UDP）。
- native addon / `process.binding` 仍可能绕过 JS 边界；高风险管理需要 OS 沙盒（Phase 4）。
- Cell 现在只代理 tools/effect/logger/aegis；events/services/config/storage/sessions 未代理，普通 DSH 插件在 Cell 里会 apply 失败。
- fs shim 只覆盖 `readFile`/`writeFile` 的同步与 promises 四个入口；其他 fs API 仍受 Node `--permission` 限制，但不经 Broker 审批/审计。
- `markUsed` 已改为 250ms 批量写；`once` 不落票据，同一插件的循环调用会反复弹窗，这是书面接受的残余（一次性票据需要额外状态，未做）。
- 多 DSH 实例共享 `~/.dsh/aegis` 文件；端口冲突会回退到 +9，但跨实例审批仍共享队列（书面接受）。
- 已批准代码在 Cell 内仍有 0day/资源耗尽风险；真正的 OS 沙盒（Windows Sandbox/WSL）用于高风险外部工具。
- Windows Sandbox 静态启用但 canary 未通过（进程提前退出）；WSL 未安装。`runExternal` 只认 fresh verified，当前一律 `NO_SANDBOX`；runner 未实现。
