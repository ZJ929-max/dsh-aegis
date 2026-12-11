# 分发方式

Aegis 是一个普通的 DSH 插件包：一个 GitHub 仓库 + 一个 npm 风格的 package.json。

## 当前状态（2026-12-11）

- `v0.2.0` 已发布但标为 **prerelease**，Release 顶部有安全警告；不要用于不可信插件。
- `0.2.1` 是安全补丁：L1/L2/L3/L8、S1/S2/S3/S4/S5、S10，以及真实 DSH Cell 冒烟。
- npm **未发布**（当前无 npm 账号）。
- 本机开发用 `scripts/deploy-dev.ps1` 把 staging profile 的 `node_modules/dsh-aegis` 指到仓库；desktop 不用 junction。

## 包长什么样

```text
dsh-aegis/
  package.json          name=dsh-aegis, dsh.bundle.patch -> ./cordis.patch.yml
  cordis.patch.yml      insert: id=aegis-bootstrap, name=dsh-aegis
  bootstrap/            Broker + Cell host + 测试插件
  lib/                  策略/解析/加载门/审批/UI/guard
  bin/aegis.mjs         CLI
  locale/               插件详情 meta.detail（随包）
  test/                 回归测试（不随包）
  docs/                 DETAIL/ARCHITECTURE/DISTRIBUTION/ROADMAP（随包；reviews 不随包）
  .github/workflows/    CI
```

安装后落在 profile 的 `node_modules/dsh-aegis`；DSH 启动时读到 bundle 的 patch，插入 `aegis-bootstrap`，再执行 `bootstrap/index.js` 的 apply。

## 三种渠道

1. 仓库 main（当前可用）

```powershell
dsh plugin --profile desktop add github:ZJ929-max/dsh-aegis#main
```

2. 发布 tag（打 tag 后）

```powershell
dsh plugin --profile desktop add github:ZJ929-max/dsh-aegis#v0.2.1
```

3. GitHub Release 的 tgz（发布后）

```powershell
dsh plugin --profile desktop add https://github.com/ZJ929-max/dsh-aegis/releases/download/v0.2.1/dsh-aegis-0.2.1.tgz
```

npm（未发布，暂不作为渠道）：

```powershell
# dsh plugin --profile desktop add dsh-aegis
```

## 安装 ≠ 启用

`dsh plugin add` 只把包放进 node_modules；DSH 只加载 `dsh.profile.bundles` 里列出的 bundle，或 profile patch 里 insert 的行。
所以还要把 `dsh-aegis` 加进 bundles（或插入 `aegis-bootstrap`），重启 DSH 才生效。这与“装上就有权限”是相反的设计。

## 安装脚本

`scripts/install.ps1` 默认从 `main` 安装，会备份 profile `package.json` 并把 `dsh-aegis` 加进 bundles；发布后可传 `-Ref v0.2.1` 钉版本。

验收：

```powershell
node scripts/verify-install.mjs --profile <profile>
aegis doctor --profile <profile>
```

`verify-install` 按 `package.json` 的 `files` 逐文件比对仓库/安装副本，并检查 dependency、bundles 或 `aegis-bootstrap` insert；drift 时 exit 1。

## 不随包分发的东西

- `~/.dsh/aegis/policy.json` / 审计 / pending / runtime：这是每个用户的本地授权状态；
- staging 用的 aegis-test / aegis-headless / aegis-accept profile；
- EigenFlux 的二进制；
- 任何 API key / 凭据。

## 验收

安装后：

```powershell
aegis doctor --profile <profile>
aegis external backends
```

应显示 profile 存在、策略链/审计校验结果、外部工具哈希、沙盒后端 `detected/verified/unavailable`。
