# Aegis 开发线路（2026-12-08 重排）

> 依据：仓库 `C:\dev\dsh-aegis` HEAD `9fbbb95`、11 个测试文件 30 项通过、四份独立评审（`docs/reviews/`）、2026-12-08 的本机实测。
> 原则：原生兼容、无版本豁免、动态授权、可回滚；只做 DSH 插件层，不重建 DSH Web 前端。

## 0. 先纠正三个事实

1. **当前 desktop 上 Aegis 的防护为 0。** profile `bundles` 里没有 `dsh-aegis`，`cordis.patch.yml` 显式 `aegis-bootstrap: disabled: true`，`127.0.0.1:47812` 无监听，进程表里没有 `cell-host.mjs`。package.json 里那个 `http://127.0.0.1:47812/` 目前是死链，而且 Plugins 页把 description 渲染成纯文本 `<p>`，不可点。
2. **加载门只是 CLI 配置改写器，不是运行中的门。** `gate.mjs` 只被 `cli.mjs` 调用；应用内 plugin-manager/HMR 会重读 profile patch 并 live 重组合，完全不经过 Aegis。DSH 0.2.3-alpha.4 的 loader hook 最早也在插件 `import()` 之后。**不改 DSH 就没有对任意 bundle 的运行时 fail-closed。**
3. **Cell 路径是加载门的旁路。** `bootstrap/index.js` 从 `cells.json` 无条件 fork；`deny` 只阻止后续 fs/net 能力申请，不阻止代码执行；`pluginId` 来自配置，可伪造身份继承 allow；运行期不校验包 hash。

## 1. 事实基线（2026-12-08 实测）

| 项 | 事实 | 证据 |
|---|---|---|
| 仓库 | `C:\dev\dsh-aegis`，main 与 origin/main 同步（`9fbbb95`），工作树干净 | git status / log |
| 测试 | 11 个测试文件 30 项全过；`npm test` 只跑 core（9 项）；CI 只跑 9 个文件（漏 cells/external） | 本地执行 / workflow |
| 运行时 | desktop 未加载 Aegis；47812 拒绝连接；`aegis doctor` 报 bundles core=23 / allow=0 / pending=16 | profile / 实测 |
| 加载门 | 只能在 `aegis apply --write` 时改写 profile；未批准 bundle 会被 drop/disable；存在把 `aegis-bootstrap` 自己 disable 的自锁路径 | gate.mjs / 实测 |
| Cell | 只代理 4 个 ctx 成员（tools/effect/logger/aegis）；events/services/config/storage/sessions/UI 全缺；fs 只包 4 个入口；net 只封 5 类方法 | ARCH-REVIEW §3 / SEC-REVIEW §1 |
| 安全 | 4 Critical：scope `..` 穿透、Cell 无启动门、state server 无鉴权可自批、网络封堵不全；另有 6 High | SEC-REVIEW §0 |
| UI | 静态链接不可点且当前死链；UI 1 小时超时后 `uiPromise` 不复位；47812 被占不重试；审批页 pending=0 与加载门 pending=16 错位 | INTEGRATION-REVIEW §1–2 |
| 分发 | 仓库无 tag；文档引用不存在的 `v0.1.0`；SSH publickey 被拒；npm 未发布；`aegis` 不在 PATH | INTEGRATION-REVIEW §3 |
| 沙箱 | 静态已启用（CIM InstallState=1、CBS 0x70、exe 10.0.26100.9949）；一次 canary 从 20:26:33 到 20:36:01 仍停在“正在下载和安装更新…”（约 60%），无 canary，进程随后消失；WSL 未安装；`runExternal` 恒 `RUNNER_NOT_IMPLEMENTED` | SANDBOX-PROBE |
| 文档 | 工作区 `aegis/` 是更旧草稿（Phase 状态、测试数、UI 结论全过期），不能作第二真源 | INTEGRATION-REVIEW §4 |

## 2. 保证矩阵（产品必须先认账）

| 对象 | 今天实际保证 | 目标保证 | 明确不能保证 |
|---|---|---|---|
| DSH 进程内加载的插件 | **0**：不加载 Aegis 时没有门；加载后门也只在 CLI 生效 | 启动前 fail-closed：未批准 bundle 不进加载路径，且 Aegis 不被自己禁用 | 应用内 plugin-manager/HMR 在运行中加载未批准插件；手动 `--patch` 覆盖 |
| Cell 内第三方插件 | 代码一定被执行；只有 fs/net 能力会被审批/拒绝 | 启动前查 policy/hash/身份；未 allow 不 fork；能力审批 + 审计 | 已批准代码的 0day、资源耗尽、native addon / `process.binding` 逃逸 |
| 外部原生工具 | 哈希 + 参数白名单；无 runner 时拒绝 | 可销毁 OS 沙箱内执行、输出回传、超时销毁 | 沙箱后端本身的 Hyper-V/内核逃逸 |
| 审批与审计 | CLI + 本地 UI + JSONL；state server 无鉴权 | token 鉴权、生命周期闭环、可核验链 | 宿主被完全控制后的伪造 |

**定位选择（需拍板）**：Cell 目前只能跑“只注册工具、只用 global fetch”的极简插件，普通 DSH 插件（events/storage/services/UI）在 Cell 里会 apply 失败。要么把产品定位收窄为“工具型插件沙箱”，要么单独立项补齐 ctx 代理；不能继续对外宣称“未修改插件都能跑”。

## 3. 团队（重组的核心）

### 3.1 席位与互斥写入范围

| 席位 | 职责 | 写入范围（仓库内） | 不碰 |
|---|---|---|---|
| Lead / 架构（`lead`） | 路线、接口、跨组件集成、发布签署、最终复核 | `docs/ROADMAP.md`、`README.md`、`docs/ARCHITECTURE.md`、`package.json` | 具体实现文件 |
| 内核（`kernel-dev`） | 加载门、解析、策略、审批生命周期 | `lib/gate.mjs`、`lib/resolve.mjs`、`lib/policy.mjs`、`lib/approvals.mjs`、`lib/capabilities.mjs`、`lib/scan.mjs`、`test/core.test.mjs` | `bootstrap/**`、`lib/external*`、UI |
| 运行时（`runtime-dev`） | Cell host、Broker、shim、外部工具、沙箱 runner | `bootstrap/**`、`lib/external.mjs`、`lib/external-cli.mjs`、`test/{bootstrap,cells,env,net,fetch,fs-async,fs-write,proc,external}.test.mjs` | 门禁/策略、UI |
| 集成/UX（`integration-dev`） | CLI、state server、审批 UI、安装脚本、入口 | `lib/cli.mjs`、`lib/ui.mjs`、`lib/state-server.mjs`、`bin/aegis.mjs`、`scripts/**`、`test/ui.test.mjs` | 内核/运行时实现 |
| 验证（`verifier`） | 独立复核、CI、staging profile、对抗测试 | `test/security*.mjs`、`.github/workflows/**`、`docs/reviews/**` | 生产代码（只读审查） |
| 安全/架构顾问 | 每个里程碑一次对抗评审 | 只写 `docs/reviews/` | 生产代码 |

### 3.2 协作协议

1. **任务先立后做**：每个改动先在团队任务板建任务，写清验收、写入范围、回滚；再 claim。
2. **一人一写区**：同一文件同一时刻只有一个作者；跨范围改动由 Lead 拆任务，不并发改同一文件。
3. **非作者复核**：每个里程碑至少一名非作者复核，复核人写「我核了哪几项」；安全敏感改动由 verifier + Lead 双签。
4. **staging 先行**：先在 `aegis-stage`（或 `aegis-test`）验证，再碰 `desktop`；碰 desktop 必须先备份并写回滚命令。
5. **证据交付**：完成时附命令、输出、文件路径；没有可复现证据不算完成。
6. **交接**：上下文将满时按 `conversation-relay`，不先做摘要压缩；任务板与 `MEMORY.md` 槽位是跨会话真源。

### 3.3 本轮评审分工（已完成）

`arch-review`（架构/DSH 加载路径/Phase 4 设计）、`sec-review`（对抗/逃逸/审计）、`integration-review`（UI/安装/发布）、`sandbox-prober`（Windows Sandbox 可用性）。四份报告在 `docs/reviews/`；吸收进 README/本文件后归档，避免协调面长期大于开发文档。

## 4. 里程碑

### M0 基线复位（0.5–1 天，Lead + integration + verifier）

- 新建干净的 `aegis-stage` profile（只含 core + Aegis），不复制 desktop 的未审插件。
- 把 `aegis-bootstrap` 从 `dsh-plugins` 的 patch 挪到 staging profile 的 `cordis.patch.yml` insert；验证 Aegis 不依赖元包审批也能加载。
- 加 `scripts/deploy-dev.ps1`（仓库 → profile，带版本/哈希校验）；版本 bump 到 `0.2.0`。
- CI 补 `cells`、`external`；`npm test` 改为跑全部 11 个文件。
- 工作区 `aegis/` 草稿按 CLEANUP 归档到 `archive/aegis-draft-2026-12-08/`，不删除；仓库为唯一真源。

**验收**：`aegis doctor --profile aegis-stage` ok；`dsh --profile aegis-stage --dump-config` 出现 Aegis；`/state` 200；11 文件全绿；desktop diff 为空。
**回滚**：删除 `aegis-stage`；desktop patch 从备份恢复。

**M0 进展（2026-12-08）**：`aegis-stage` 已建（profile-patch insert + junction 到 `C:\dev\dsh-aegis`）；首次启动日志出现 `[aegis] bootstrap loaded` / `[aegis] state server http://127.0.0.1:47812`。首次启动仍读到了 desktop 的 `cells.json` 并无条件启动 bili Cell——这不是配置错，而是 C2 的真实表现；已给 staging 单独 `cellsFile`，待 M1 后复测。`scripts/test-all.mjs` 11/11、`scripts/deploy-dev.ps1` 冒烟通过；草稿归档仍待做。

### M1 安全止血 + Cell 接门（2–3 天，kernel + runtime + integration + verifier）

**目标**：先让“批准了一个能力”不等于“批准了整台机器”，并让 Cell 不再绕过加载门。

- **C1**：`scopeMatches` 改为 realpath + `path.relative` 根内判定；判定与真正 `readFileSync/fetch` 使用同一个规范化结果；`net` 单独解析 URL（origin + 路径段）；私网/回环/跨源重定向过滤未在本轮做，列入 M2 的 Broker 收口。
- **C3**：state server 的 `/state`、`/url`、`/`、`/api/*` 全部要求 token；`/` 不再无 token 泄露 token；端口回退 + runtime 文件；token 只在启动 stderr/受保护文件出现。
- **C4**：Cell 网络封堵补 `tls.connect`、`net.Socket.prototype.connect`、`dgram`、`http2`、`dns.promises`、全局 `WebSocket`；做 E2E 探针；`process.binding`/native 写入残余风险。
- **C2**：`startCell()` 先查 policy：`deny` 不 fork、无记录不 fork（生成 pending）、`allow` 且 hash 匹配才 fork；`pluginId` 改为“包名 + 内容 hash”派生，拒绝配置自由字符串。
- **H3**：`contentHash` 纳入 `package.json`、锁文件/依赖树与关键非 JS 资产；或改为“tarball + 锁文件”绑定。
- 新增测试：`cells-deny`、`scope-traversal`、`state-auth`、`net-bypass`。

**验收**：上述测试全绿；30 项旧测试不回归；Cell 无 `allow` 时进程不存在；一次 fs.read 授权无法读授权根之外的文件；无 token 的 `/state` 返回 401。
**回滚**：按文件 revert；不涉及 desktop。

**M1 进展（2026-12-08）**：C1 realpath/`path.relative` + URL scope 已落；C2 Cell 启动门已落（真实 staging 上未批准的 bili Cell 输出 `cell refused: no policy record`，无 fork）；C3 state server 全部端点 token 化（真实 staging：无 token `/`、`/state` 均 401，带 token `/state` 200、`/` 302）；C4 网络封禁补 tls/dgram/http2/dns.promises/WebSocket/`net.Socket.prototype.connect`。17 个测试文件 119 项全绿。

**M1 残余（写进 README，不假装已修）**：具名 `dns.lookup` 回调走 C++ getaddrinfo，JS 层拦不住（可解析但无法建立 TCP/UDP）；native addon / `process.binding` 仍可绕过；Cell ctx 仍只有 tools/effect/logger/aegis，普通 DSH 插件不能跑；state runtime 文件在硬杀进程时会残留。

### M2 强制面与可证伪（2–3 天，kernel + Lead + verifier）

**目标**：把“能不能拦住”变成可复现的事实，并明确产品边界。

- 拍板 D1：**A** 推动 DSH 增加组合期 plugin admission 扩展点（唯一能运行时 fail-closed 的路）；**B** 常驻守卫插件监听 `plugin-manager/changed` 做事后隔离，并明确 fail-open 窗口。推荐先做 B 的工程实现 + 同步提 A 的上游需求，不对外宣称 fail-closed。
- 修自锁：`planApply` 不得 disable `aegis-bootstrap`；Aegis 作为门禁基础设施单独放行（自举，不是版本豁免）。
- `aegis doctor` 增加 `ENFORCEMENT: ACTIVE|INACTIVE`，列出 bundle 是否存在、被哪层 patch disable、live cell 数、PM/HMR 是否可用。
- `gate-e2e`：临时 profile + fixture bundle，插件顶层写 marker；未批准时 marker 不存在，批准后存在。
- 与 DSH 上游的接口提案：`(row, context) => allow|deny(reason)`，在 `prepareProfileEntries` 同阶段、import 前求值。

**验收**：`doctor` 在 desktop 输出 INACTIVE 且原因正确，在 aegis-stage 输出 ACTIVE；gate-e2e 通过（<90s）；未批准 bundle 的顶层代码确实没执行。

**M2 进展（2026-12-08）**：自锁已修（`planApply` 不 disable `aegis-bootstrap`，core 新增回归）；`aegis doctor` 已输出 `ENFORCEMENT`；实测 desktop `INACTIVE (aegis-bootstrap disabled by profile; state server not running)`、aegis-stage `ACTIVE`。
**M2 进展（补）**：B guard 已落（`lib/guard.mjs`，监听 `plugin-manager/changed`）；启动扫描实测 disable 未批准的 bili 条目并写 `guard-disabled` 审计。gate E2E 已手工通过：临时 profile 中未批准的 fixture bundle 被 `apply` drop，boot 后 marker 文件不存在，Aegis 正常加载。
**M2 完成（2026-12-08）**：guard 已写回 profile patch（`addGuardDisable`，`apply` 会清除 guard 块）；上游提案在 `docs/UPSTREAM-ADMISSION.md`。非阻塞后续：gate-e2e 自动化、desktop 从 `dsh-plugins` 元包迁到 profile-patch 后再启用；fail-open 窗口仍然存在，README/ARCHITECTURE 已明示。

### M3 生命周期/审计/策略硬化（2–3 天，kernel + integration + verifier）

- **H1/H2**：policy 链加 HMAC（密钥 `~/.dsh/aegis/key`，0600）；保留最近 N 个历史哈希；新增 `verifyAudit` 并在 doctor/启动时跑；`loadPolicy` 解析失败显式失败，不静默空策略。**已完成 2026-12-08**：HMAC + 旧链迁移告警、`verifyAudit` + 截断 anchor、损坏策略抛错；doctor 增加 `audit` / `policyKey` 字段。
- **H4/H5/H6**：fs shim 覆盖更多入口（或明确“只保证这四个”）；实测 fork env 是否替换；`sessionGrants` 改嵌套 Map / JSON key；所有 cap 过 `normalizeRequest`。
- **H6 审批语义**：`once` 落一次性票据；`always` 不把旧 grant 升级；不用 `'runtime'` 顶替 version/hash；`markUsed` 批量写，避免每个文件一次全量写。**已完成**：`always` 只追加单条 grant 并保留 version/hash；`markUsed` 250ms 批量；`once` 保持“每次调用重新申请”，书面接受。
- **UI 生命周期**：`uiPromise` 关闭时复位；端口 47812 占用回退 47813-47821；`runtime/<pid>.json`；`/healthz`；DSH 退出时 dispose。
- **UI 语义**：页面明确区分“运行时能力申请”和“加载门待批 bundle”，或给出 `aegis scan/apply` 指引，消除 pending=0 的误导。

**验收**：SEC-REVIEW 的 Critical/High 全部关闭或有书面接受理由；UI 超时/端口冲突/双实例/退出无残留四条验收全过。

**M3 进展（2026-12-08）**：H1/H2 已完成（HMAC + 旧链迁移告警、`verifyAudit` + 截断 anchor、损坏策略抛错、doctor 字段）；H6 已完成 `normalizeRequest` 词表、session key JSON 化、`always` 只追加单条 grant 并保留请求 version/hash、scope/payload 长度上限；UI 已完成端口回退（47812→+9）和“本页只列运行时申请”的语义提示。现有用户 `policy.json` 仍是 legacy 链（没有强制改写用户策略；下一次 save 自动签 HMAC）。测试 17 文件 119 项全绿。`markUsed` 已改 250ms 批量写；fork env 替换已由 `env.test` 验证。`once` 每次调用重新申请、fs 只代理 4 个入口、双实例共享文件列为书面接受的残余（见 ARCHITECTURE）。M3 完成。

### M4 Phase 4 沙箱（条件性，3–5 天，runtime + verifier；当前不排期）

- **前置（M4a，0.5 天）**：`probeBackends` 改为“静态预检 + 一次性 canary 握手 + 缓存”，doctor 区分 `detected / verified / unavailable`；在功能 canary 通过前，`runExternal` 保持 `NO_SANDBOX`，不写 runner。
- **M4b（canary 通过后）**：可靠探针 + runner。
- Windows Sandbox runner：`.wsb` 模板（禁网、只读输入 + 唯一读写输出）、`job.json`/`run.ps1`、参数数组不拼命令行、stdout/stderr/exit code 回传、超时杀进程树、残留检查。
- 失败模式按 ARCH-REVIEW §4.7 全测：`NO_SANDBOX`、`SANDBOX_START_TIMEOUT`、`GUEST_LOGON_FAILED`、`TIMEOUT_KILLED`、`OUTPUT_MISSING`、`HASH_MISMATCH`、`ARGS_REJECTED`、`RESIDUE_LEAK`。
- 验收：EigenFlux `--version` 在沙箱内跑通并返回；超时 5s±2s 杀干净；网络默认关闭；替换 exe 后拒绝；并发串行无残留。

**若 canary 仍失败**（本次即如此）：M4 阻塞，M4a 只交付“可信探针 + 明确不可用”，保持 `NO_SANDBOX` 拒绝；明确写“Phase 4 未启动”，不拿进程级包装冒充沙箱。重试 canary 的时机：Windows Update 完成 / 首次 provisioning 结束后；不在工具调用路径里冷启动沙箱。

**M4 进展（2026-12-08）**：M4a 完成。`probeBackends` 返回 `{backend,state:detected|verified|unavailable,...}`；`aegis external verify-sandbox --timeout-seconds N` 运行一次性 canary 并写 `~/.dsh/aegis/sandbox-probe.json`（verified 24h / failed 15m）；`runExternal` 只在 fresh verified 时放行。本机结果：windows-sandbox=detected（sandbox process exited before canary），WSL=unavailable；清理后无 WindowsSandbox* 残留。M4b 阻塞，runner 未开始。

### M5 分发与 UX 收口（2 天，Lead + integration + verifier）

**M5 进展（2026-12-08）**：版本已 bump 到 0.2.0；`npm pack` 通过（34 文件，含 locale/docs）；新增 `scripts/verify-install.mjs` 并实测 aegis-stage `ok=true`；用本地 tarball 在干净 `aegis-release-test` profile 安装（`verify-install ok=true`）并真实 boot 出 `[aegis] bootstrap loaded` + state server；`scripts/install.ps1` 默认 `main` 并提示 verify；`aegis ui --open` 已实现；`locale/` + `docs/DETAIL.md` 插件详情已加（页内不提供批准按钮）。未做：tag/GitHub Release/push（需人类对 GitHub 的明确授权）、npm 发布、开始菜单快捷方式。

- 0.2.0：`CHANGELOG`、tag、GitHub Release tgz + SHA256；remote 切 HTTPS 或配 SSH key。
- `install.ps1` 原子安装（依赖 + bundles + verify-install），禁止无备份整文件重写；卸载验收。
- 入口：`aegis ui --open` + 开始菜单快捷方式 + 插件详情 `meta.detail` 链接；页面写明“需 DSH 运行”；不承诺页内批准。
- 文档：README/DISTRIBUTION/ARCHITECTURE 只写真实能力；`npm test` = 17 文件 119 项；无 PATH 时给 `node bin/aegis.mjs` 写法。

## 4.1 0.2.1 安全补丁（已完成，待发布）

v0.2.0 已在 GitHub 标为 prerelease，并加安全警告。0.2.1 目标修 P0：

- L1 core 只按包名信任 → profile 内伪造 `@deepseek-ai/*` 必须 pending/非 core。
- L2 `planApply` 不得 drop `dsh-aegis` 自举 bundle。
- L3 patch insert 使用与 DSH 同款 YAML 解析（块式/流式都识别，解析失败 fail-closed）。
- L8 `testMode` 必须同时有环境变量 `AEGIS_TEST_MODE=1`，profile config 单独不够。
- S2 fetch 禁用自动 redirect，逐跳校验 scope。
- S3 `decisions/<id>.json` 加 HMAC，未签名/坏签名拒绝。
- S1 Cell 启动前拒绝 pluginDir 内 reparse point/hardlink。
- S4 执行只认 canonicalPath，审批后路径变化拒绝。
- S5 `contentHash` 覆盖 test/docs，symlink/junction 绑定目标内容。

**完成（2026-12-11）**：上述 P0 全部落；另修 S10 `argsAllow` 全参数检查、L6 doctor 伪造 runtime 不能 ACTIVE。测试 **17 文件 119 项全绿**；真实 DSH Cell 冒烟通过（`[aegis] cell started test:test-plugin` + `registered demo_echo/demo_read`，Electron fork 为 Node）。0.2.1 待 tag/Release；v0.2.0 保持 prerelease + 安全警告。

## 5. 决策点（需要人或评审拍板）

| 编号 | 决策 | 何时 | 建议 |
|---|---|---|---|
| D1 | 加载门：推动 DSH admission 扩展点（A）还是守卫插件事后隔离（B） | M2 前 | 先 B 落地 + 同步提 A；对外只承诺 preflight，不宣称运行时 fail-closed |
| D2 | Cell 定位：只支持工具型插件，还是补齐 events/services/config/storage | M2 前 | 先收窄并写进 README；补齐单独立项 |
| D3 | 沙箱后端：Windows Sandbox / WSL / 接受残余风险 | M4a 后 | 静态启用但 canary 未通过、WSL 未安装 → 先只做可信探针 + 保持拒绝；不要现在改 Phase 4 为“已就绪” |
| D4 | 何时在 desktop 启用 Aegis | M1/M2 后 | staging 全绿 + 备份 + 回滚演练后再开 |
| D5 | 页内审批 | M5 后 | 保持 CLI/外部页/详情链接；除非 DSH 提供运行时 client API，不重建前端 |
| D6 | 工作区草稿 | M0 | 归档，不删除；仓库唯一真源 |

## 6. 风险与未知

| 风险 | 影响 | 缓解 |
|---|---|---|
| 无运行时强制点 | 「不可绕过」承诺落空 | 明确保证矩阵；preflight + 启动器；上游提案 |
| 门禁自锁 | Aegis 被自己 disable，运行时失效 | M2 修复 + E2E |
| Cell 自批 | C3+C4 组合可让 Cell 给自己批权限 | M1 先加 token + 封网，再谈启用 |
| Cell 兼容性不足 | 真实插件装上就坏 | D2 收窄定位或补 ctx；README 写清 |
| 具名 `dns.lookup` / native addon / `process.binding` | 可解析 DNS 或绕过 JS 权限层 | 写入残余风险；高风险走沙箱；M3 评估 `--import` preload 与 Node 权限面 |
| B 路线 fail-open 窗口 | 运行中 plugin-manager 加载的未批准插件已经 import | 守卫插件事后隔离 + doctor 明示；上游 admission 才是根治 |
| runtime 文件硬杀残留 / 47812 被占 | doctor 误判、第二实例无 UI | M3 启动清死 pid、端口回退 |
| Windows Sandbox 假阳性 | 以为在沙箱里，其实裸跑 | canary 探针 + `NO_SANDBOX` 拒绝 |
| 安装副本漂移 | 跑的版本与仓库不一致 | deploy 脚本 + 哈希校验 + verify-install |
| 评审文档膨胀 | 协调面大于开发文档 | 吸收后归档到 `docs/reviews/archive/`，跑 `coord-audit --strict` |

## 7. 未来 72 小时

1. 已完成 M0（`aegis-stage` 加载 Aegis、CI 全量、deploy 脚本）与 M1（C1/C2/C3/C4，17 文件 119 项全绿）；staging E2E 已验证未批准 Cell 不 fork、无 token 401。
2. 做 M2 剩余：B 路线守卫插件（监听 plugin-manager 变更）或 DSH 上游 admission 提案；补 gate-e2e。
3. 做 M3：H1/H2 策略/审计 HMAC、fs shim 覆盖、once/session/always、UI 语义与端口回退。
4. desktop 从 `dsh-plugins` 元包迁到 profile-patch 后再启用；M3 未过不动 desktop。
