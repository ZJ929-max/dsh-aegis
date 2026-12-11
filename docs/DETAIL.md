# Aegis 权限门

Aegis 是 DSH 的插件层，不是系统服务：不装驱动/服务、不改注册表/防火墙、不建计划任务。

## 状态

- 加载门是**启动前 preflight**；应用内 plugin-manager/HMR 由 B 路线 guard 事后 disable，存在明确 fail-open 窗口。
- Cell 启动前按包名 + contentHash + version 查 policy；未批准不 fork。
- state server 的 `/state`、`/url`、`/healthz`、`/` 全部要求 token。

## 审批页

本页**不提供页内批准/拒绝**。打开 `http://127.0.0.1:47812/` 会要求 token；token 在 DSH 日志或：

```text
~/.dsh/aegis/runtime/state-<pid>.json
```

也可以运行：

```powershell
aegis ui --open
```

## 沙箱

`aegis external backends` 显示 `detected / verified / unavailable`。Windows Sandbox 当前静态启用但 canary 未通过、WSL 未安装；`runExternal` 只认 fresh `verified`，当前一律 `NO_SANDBOX`。

## 文档

- `docs/ARCHITECTURE.md`：边界与残余风险
- `docs/DISTRIBUTION.md`：安装/发布状态
- `docs/ROADMAP.md`：里程碑
