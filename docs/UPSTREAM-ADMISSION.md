# DSH 上游提案：组合期插件准入扩展点（A 路线）

## 问题

Aegis 的加载门只能在 CLI `apply` 时改写 profile。应用内 plugin-manager/HMR 会重读 patch 并 live 重组合（`dsh-plugin-manager/src/index.ts:1425-1434`、`dsh-hmr/src/index.ts:937-983`），不经过 Aegis；Cordis 的 loader hook 最早也在插件 `import()` 之后（`cordis-plugin-loader/src/config/entry.ts:266` vs `272`）。因此当前 B 路线只能事后 disable，存在明确的 fail-open 窗口。

## 提议

在 DSH 已有的组合期准入 `prepareProfileEntries` 同阶段，增加一个扩展点（不是改前端）：

```ts
// dsh-app-boot: 在 import 之前、对每个 EntryOptions 求值
type PluginAdmission = (row: EntryOptions, context: ProfileContext) =>
  | { allow: true }
  | { allow: false, reason: string, disabled?: boolean }

// 注册方式：bundle/profile 插件在 boot 前提供，或在 profile.json 声明一个 admission provider
```

要求：

1. 在 `mountRootInclude` 组装根 include 行时调用，先于 `EntryGroup.update` 的 `import()`。
2. fail-closed：provider 抛错/超时按拒绝处理，并打印 reason。
3. 同一 profile 内只允许一个 provider；provider 本身走 TCB/受保护路径，不能被待审插件替换。
4. 结果写回 `disabled: true`（与现有兼容性 preflight 一致），不需要新格式。
5. 提供只读的 `admission/decided` 事件，供 UI/审计订阅。

## Aegis 侧接入

`lib/gate.mjs` 的 `evaluate(profileDir)` 已经能算出每行的 decision/hash/version；provider 只需调用同一函数并返回 allow/deny(reason)。这样：

- 加载门从 CLI 改写器变成真正的 import 前 fail-closed；
- 应用内 plugin-manager/HMR 也走同一准入；
- B 路线可以作为没有该扩展点时的降级方案保留。

## 验收

1. 临时 profile + 未批准 fixture bundle：boot 后 marker 不存在，`admission/decided` 有 deny 记录。
2. 批准后同一 profile：marker 存在。
3. HMR 应用内启用未批准插件：被拒，不执行顶层代码。
4. provider 抛错：boot 继续但该行 disabled，日志有 reason（或按产品决定整体失败）。

## 现状

在 DSH 提供该扩展点之前，Aegis 采用 B 路线：`lib/guard.mjs` 监听 `plugin-manager/changed`，对已 import 的未批准条目 `entry.update({disabled:true})` 并写回 profile patch；`docs/ARCHITECTURE.md` 已明确这是 fail-open 事后止损。
