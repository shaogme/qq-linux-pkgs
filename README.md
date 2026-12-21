# QQ Linux 软件包发布器

本仓库从腾讯官方 pcConfig 获取 QQ Linux 资产元数据，验证分发包，并将完整版本发布到 GitHub Releases。Rust 发布器生成统一的仓库级 Artifact Manifest，并支持远端 Release 恢复与每日检查状态记录。

## 发现与版本批次

来源探测使用固定的四提供方 RFC 8484 DoH profile：Cloudflare、Google Public DNS、AdGuard 是必需视图，DNSPod 是可选诊断视图。profile v1 将 `qzonestyle.gtimg.cn` 作为路由发现种子；四个解析器都曾从该腾讯主机返回 `cloud.tc.qq.com` 分支，且只读探测已从这条路由取得 `3.2.36`。候选主机由官方主机、profile 种子、本次命令的 `--route-host` 输入和实时 CNAME 闭包形成；不读历史 DNS 路由、报告或上次运行缓存。每个 DNS 视图按 provider、规范主机名和记录类型隔离。相同 `(route_host, IP)` 的多 provider 来源分别记录；同一 IP 上的多个 route host 共享缓存/编码矩阵，但各自保留独立 nonce 检查。HTTP Host、TLS SNI 和证书校验始终使用官方主机名。结果描述所选地址族的当前多视图观测，不代表全部 CDN 节点或全球一致性。

`probe` 和 `publish` 都要求 `--address-family ipv4|ipv6|dual`。ipv4 以 A/CNAME 为必需 view，ipv6 以 AAAA/CNAME 为必需 view，dual 同时要求 A/AAAA/CNAME；未选地址族的结果只作诊断。必需 DNS view 失败、没有安全连接路由、所选答案含非全球单播地址或预算停止都会让批次不完整。DNSPod 和未选地址族失败只记录非阻塞诊断。

每个不同 IP 按固定顺序执行序号 1–8 的缓存与内容编码矩阵，每个 `(route_host, IP)` 关联另执行序号 9 的独立 nonce 检查。记录每个有效响应、缓存头白名单和原始 JSON。每批最多 17 个候选主机，包含官方主机和 profile 种子；最多 16 个备用主机由 profile 种子、手动输入及 CNAME 闭包共享。每条 CNAME 链最多 16 条边；每 provider 64/全批 256 个唯一 DNS 查询。HTTP 最多 16 个唯一 IP、272 个 route/IP 关联、400 个逻辑请求和 1,200 次尝试；56 个关联且覆盖 16 个 IP 时需要 184 个逻辑请求。单个响应最多 2 MiB，压缩实体和解压 JSON 各自累计最多 64 MiB；单条 DNS wire 响应最多 65,535 字节，所有 provider 与重试累计最多 16 MiB。DoH/HTTP 并发及 5 分钟网络截止时间也有上限。所有必需 DNS 查询和预算检查完成后才启动 HTTP。失败会保留其它路由证据；不完整批次或同版本冲突都不会进入发布流程。`no-cache` 请求只记录缓存观测信号，不证明绕过缓存。

探测报告 schema 为 v2，观测通过 `route_hosts` 表示 IP 共享矩阵覆盖范围；scope 的 `budget_version` 为 2。DoH profile 仍为 v1，检查状态 schema 仍为 v1。

空 Manifest 的首次批次必须同时发现并校验 `3.2.35` 与 `3.2.36`，并按语义版本从低到高处理；低于 `3.2.35` 的版本不发布。首发种子同样要求完整的 7 项资产、来源校验、下载校验和格式/架构检查。后续只考虑高于 Manifest 最新版本的候选。

## 支持范围

| 架构 | 支持格式 |
| --- | --- |
| x86_64 | DEB、RPM、AppImage |
| arm64 | DEB、RPM、AppImage |
| loongarch64 | DEB |

每个版本必须包含全部 7 个资产。包名中的版本、架构和格式必须与官方配置吻合；缺包、旧版本链接或未知来源都会阻止整个发现批次。MIPS 和其他格式/架构不属于当前范围。

发布标签使用 `qq-v<版本>`，例如 `qq-v3.2.37`。资产采用固定命名，例如 `QQ_3.2.37_x86_64_deb.deb`。每个 Release 附带该版本自己的 `manifest.json`。

## 发布流程

1. 预检 Manifest、状态、报告路径和 CLI 输入；读取并校验 Manifest，再创建不发网络请求的 source client。
2. 通过固定四 provider DoH profile 完成 DNS 闭包和预算检查。完整或部分报告都先原子写入；只有报告成功且探测完整时才访问 GitHub。
3. 将官方 pcConfig URL 固定到每个 DNS 发现的 IP；每个 IP 执行八项缓存/编码矩阵，每个 route/IP 关联执行独立 nonce 检查。禁止代理和重定向。DNS/HTTP/解压/来源失败保留为脱敏批次证据。只有完整且无同版本冲突的批次才校验候选版本。空 Manifest 必须包含 `3.2.35` 与 `3.2.36`；更低版本只作为观察值。
4. 探测报告成功且完整后，检查 Manifest、远端标签/Release 和草稿。
5. 按版本升序逐项请求腾讯签名 URL、下载并验证资产。检查 HTTP 完整性、SHA-256，以及 DEB ar 成员、RPM 包内版本/架构元数据或 AppImage ELF 架构。
6. 将每个版本的全部资产和版本 Manifest 上传到 GitHub Release 草稿；验证远端内容后才公开 Release。某个版本失败时停止后续版本。
7. 成功或部分成功时原子更新仓库 Manifest 和检查状态。若远端 Release 已发布但本地索引未提交，下次运行会核验远端并恢复索引。

SHA-256 是下载字节的内容指纹，不是腾讯发布者的密码学签名。RPM 元数据校验也不验证发布者签名。pcConfig 当前不提供官方预期 SHA-256。

## Rust workspace

| Crate | 职责 |
| --- | --- |
| `qq-release-core` | 版本、资产、Manifest、批量策略、状态模型和端口定义 |
| `qq-release-source` | 固定四 provider RFC 8484 DoH、DNS wire parser、pcConfig 缓存/编码矩阵、固定目标和观测、腾讯签名 URL、受限下载和软件包校验 |
| `qq-release-github` | GitHub Release、标签及资产 API |
| `qq-release-app` | 批量发布编排、幂等和恢复 |
| `qq-release-cli` | `qq-release` 命令、配置、状态文件和原子写入 |

工作流每次只构建并调用一次 CLI。版本排序、发布循环和来源校验均由 Rust 程序负责。

## 仓库数据

| 路径 | 用途 |
| --- | --- |
| `artifacts/manifest.json` | 本仓库发布过的版本和资产的权威索引。 |
| `state/last-check.json` | 最近一次检查结果；每次工作流运行都更新并提交。状态 schema v1 记录 profile、地址族和是否使用临时路由输入，不保存主机名或 DNS 答案。 |
| `docs/rfcs/0001-github-release-artifact-publishing.md` | 发布范围、安全约束、恢复语义和原始验收条件。 |
| `docs/rfcs/0002-ip-deduplicated-pcconfig-probe.md` | 按 IP 复用 HTTP 矩阵的证据语义、预算和 schema 2 规则。 |

Manifest 记录版本、标签、更新时间、官方来源配置、每个包的规范名称、上游原始文件名、架构、格式、大小、SHA-256、去除临时签名参数的来源 URL 和 Release 资产 URL。Release 清单和仓库清单由同一数据模型生成。

## 本地开发

需要 Rust 1.88 或更高版本。发布工作流与 CI 固定使用 Rust 1.88.0。HTTP 使用 Rustls 并禁用环境代理；程序不依赖系统 `curl`、`rpm`、`dpkg-deb` 或 `ar` 命令。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo build --locked --release -p qq-release-cli
cargo cop --all-targets --all-features --workspace
```

本地命令行入口：

```sh
cargo run --locked --release -p qq-release-cli -- publish \
  --manifest artifacts/manifest.json \
  --state state/last-check.json \
  --probe-report /tmp/qq-release-probe \
  --address-family ipv4 \
  --repository OWNER/REPOSITORY
```

单独执行只读探测时，输出目录必须尚不存在。工具会在同一父目录暂存 schema v2 报告和有效响应 JSON，再原子移动到目标；不完整探测会保存部分证据后以非零状态退出。报告只写，不提供导入或重放入口。

```sh
cargo run --locked --release -p qq-release-cli -- probe \
  --output /tmp/qq-pcconfig-probe \
  --address-family ipv4 \
  --route-host edge.example.net
```

## GitHub Actions 与状态

- `CI` 执行格式检查、Clippy、workspace 测试、CLI 构建和 `cargo cop --all-targets --all-features --workspace`。
- `Publish QQ` 每日 UTC 03:17 运行，也支持手动触发。profile v1 的路由种子由程序自动应用；人工 dispatch 仍可提供无默认值的一次性额外 `route_host`，cron 不传该输入。报告放在 `$RUNNER_TEMP`，运行后清理。任务串行排队，workflow 不推导版本，也不在 shell 中循环发布。
- 发布 workflow 仅授予 `contents: write`。CLI 失败后仍提交已写出的状态和已完成版本 Manifest；状态文件缺失时 workflow 失败，不伪造结果。

`state/last-check.json` schema v1 的关键字段：

- `observed_versions`：完整发现成功后去重、升序排列的版本；整体发现失败时为空。
- `published_versions`：本轮已确认发布或远端核验恢复的版本，按处理顺序排列。
- `latest_published_version`：已写入 Manifest 的最新版本。
- `provider_profile`：固定的 `qq-pcconfig-doh` profile ID 和版本 1。
- `address_family`：本轮选择的 `ipv4`、`ipv6` 或 `dual` 范围。
- `used_transient_route_host`：本次是否有合法的一次性用户路由输入；profile 内置种子不计入；不保存输入值。
- `status`：`published`、`no_new_version` 或 `failed`。

部分批次失败时，已完成的版本仍会写入 Manifest 和 `failed` 状态，随后 CLI/workflow 返回失败。远端 Release 已公开而默认分支索引尚未更新时，下次运行会核验 Release 清单、资产名称、大小和 SHA-256，再恢复仓库 Manifest。启用每日 workflow 前，管理员须配置默认分支写权限。
