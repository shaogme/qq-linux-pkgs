# RFC：通过 GitHub Releases 发布 QQ Linux 软件包

- **状态**：已实施；启用发布前仍需配置默认分支写入权限
- **日期**：2026-12-04
- **范围**：QQ Linux 软件包的发现、获取、校验、归档和 GitHub Release 发布

## 摘要

本 RFC 定义一套每日运行、可重试且可审计的 QQ Linux 软件包发布机制。工作流调用 Rust 发布器，通过固定的四提供方 RFC 8484 DoH profile 发现腾讯 pcConfig 路由视图，完成完整性预检后按语义版本顺序发布通过格式校验的软件包，并从同一份数据生成仓库级 Artifact Manifest 和 Release 附带的版本清单。Cloudflare、Google Public DNS 和 AdGuard 是必需视图；DNSPod 是可选诊断视图，其失败不阻止批次完成。profile v1 固定包含经 DNS 和完整 HTTP 矩阵验证的路由发现种子 `qzonestyle.gtimg.cn`。

RFC v1 不进行通用历史回填。空 Manifest 时必须完整发现并校验官方来源首发种子 `3.2.35` 与 `3.2.36`，依序发布；低于 `3.2.35` 的版本不发布。此后仅发布高于 Manifest 最新版本的候选。`3.2.34` 及更早版本的来源登记、资产矩阵和回填仍不属于 v1。2026-12-05 的实时 DNS 检查发现，四个固定 DoH provider 对官方主机 `qq-web.cdn-go.cn` 都返回 `any.cdn-go.cn.tegsea.tc.qq.com`，没有自动返回 `cloud.tc.qq.com` 分支；但四个 provider 对 `qzonestyle.gtimg.cn` 都返回 `qzonestyle.gtimg.cn.cloud.tc.qq.com`。以 `qzonestyle.gtimg.cn` 作为临时路由输入进行的完整只读 probe 获得 144 条观测，批次完整且无失败/冲突，并观察到 `3.2.36`。因此 profile v1 将该主机作为固定种子；显式 `--route-host` 仍是仅本次运行有效的附加输入。每日检查无论发现新版本、无需发布还是失败，都要更新并提交检查状态文件。

## 背景与现状（RFC 提出时）

RFC 提出时，仓库包含两个临时工具：

- `scripts/fetch_pcconfig.py` 曾从腾讯 `latest/rainbow/pcConfig.json` 端点探测并保存不同响应体；这类历史材料已从仓库删除，不能作为运行时输入。
- `scripts/check_linux_packages.py` 曾从历史材料提取腾讯下载链接、请求临时签名、下载软件包并检查传输、文件格式和 SHA-256。下载字节保存在临时目录，报告仅记录检查结果和计算出的指纹。
- 当时的 `flake.nix` 通过 Nix 包装上述 Python 脚本；Rust Cargo workspace 尚未实现。这些工具不是发布工作流的运行时。实施后，Python 脚本、Nix 包装、原始 pcConfig 和旧检查报告都已从仓库移除。
- 当时仓库没有 GitHub Actions 发布工作流，也没有版本级软件包 Artifact Manifest。
- 当前下载检查器只对 pcConfig 中的原始 URL 检查 `qqdl.gtimg.cn` 白名单；签名接口返回的 URL 和 curl 跟随的重定向目标没有同等的主机白名单校验。发布流程必须在签名前后和每次重定向时都限制 scheme/host，避免把受信任输入检查误当成下载目标检查。
- 当前 RPM 校验只检查 RPM lead 和紧随其后的头部魔数，不核对完整 RPM 元数据、包内版本/架构或发布者签名。新流程不得将该浅层检查描述为密码学签名验证。

历史下载检查记录的自足文字摘要如下；原始检查报告和 pcConfig 文件已删除：

| 软件包版本 | 唯一下载地址数 | 通过 | 失败 | 观察结果 |
| --- | ---: | ---: | ---: | --- |
| 3.2.32 | 1 | 0 | 1 | MIPS 地址返回 HTTP 404 |
| 3.2.34 | 7 | 2 | 5 | 5 个地址返回 HTTP 404，只有 x86_64 deb 和 arm64 rpm 通过 |
| 3.2.35 | 7 | 7 | 0 | 所有报告中的软件包均通过 |
| 3.2.36 | 7 | 7 | 0 | 所有报告中的软件包均通过 |
| **合计** | **22** | **16** | **6** | 报告未保存软件包本体 |

`3.2.34` 和 `3.2.35` 的 pcConfig 都把 MIPS 地址指向名为 `QQ_3.2.32_...mips64el...deb` 的包；该地址在报告中返回 404。该包不能作为 `3.2.34` 或 `3.2.35` 的 MIPS 产物发布。现有检查器也只计算收到文件的 SHA-256，pcConfig 没有提供预期校验和；因此这些哈希是仓库记录下来的内容指纹，不等同于腾讯签名或独立真实性证明。

## 目标

1. 每日通过固定的四提供方 RFC 8484 DoH profile 探测官方 pcConfig 身份；只有必需 DNS 视图、选定地址族和 HTTP 矩阵完整且无冲突的观测批次才可进入版本策略和发布流程。Manifest 为空时要求 `3.2.35` 和 `3.2.36` 同批完整通过校验，之后只发布高于最新已发布版本的批次候选。
2. 用单一、版本化的 Artifact Manifest 描述所有已发布版本和软件包资产。
3. v1 不回填启用时点之前的版本；历史来源和版本资产矩阵需由后续 RFC 单独定义。
4. 对官方 pcConfig 身份执行有界的路由、缓存和内容编码探测，保留每个有效观测及其原始 JSON，再独立按发布策略筛选版本。
5. 发布前验证包的来源、版本、架构、格式、下载完整性和 SHA-256。
6. 每日运行都更新并提交 UTC 检查时间戳及检查结果，包括没有新版本和运行失败的情况。
7. 发布过程可重入：重复运行不产生重复版本；中断后能从 GitHub Release 和清单恢复状态。

## 非目标

- 构建、修改或重新打包 QQ 二进制文件。
- 维护所有腾讯 CDN 节点的历史快照。
- 将签名下载 URL、临时令牌或完整下载响应写入仓库。
- 把“下载成功”解释为软件发布者对该文件的密码学签名认证。

## Rust workspace 与 crate 设计

发布器作为仓库根目录下的 Cargo workspace 实现。workspace 包含一个负责组合流程的 CLI 和四个职责明确的库 crate；发布规则、下载逻辑和 GitHub API 交互均由 Rust 程序完成，GitHub Actions 只负责编译/调用程序、提供权限并提交其生成的仓库文件。

```text
Cargo.toml                 # workspace 成员、edition、MSRV 和共享依赖版本
Cargo.lock                 # 提交并在 CI/工作流中使用 --locked
crates/
  qq-release-core/         # 领域模型、发布策略、Manifest/状态 schema 和端口 trait
  qq-release-source/       # pcConfig、签名接口、受限下载及软件包校验
  qq-release-github/       # GitHub Release/标签/资产 API 适配器
  qq-release-app/          # 发布用例、状态机、幂等和恢复编排
  qq-release-cli/          # qq-release 可执行程序及命令行/环境配置
```

根 `Cargo.toml` 使用虚拟 workspace manifest，采用 Rust 2024 edition、`resolver = "3"`，并将 MSRV 固定为 Rust 1.88；各 crate 从 workspace 继承 edition 和 MSRV，共享依赖版本集中声明在 `[workspace.dependencies]`。实现时如有依赖要求更高 MSRV，须同步调整 workspace MSRV 和 CI 工具链，不得让成员 crate 各自漂移。

| Crate | 类型与职责 | 明确不负责 |
| --- | --- | --- |
| `qq-release-core` | 定义语义版本、支持的资产键、来源策略、Artifact Manifest、检查状态等共享模型；实现版本比较、策略和 schema 约束；声明供应用层使用的上游来源与 Release 存储端口。保持确定性，不执行网络、文件系统或 GitHub 操作。 | 命令行解析、HTTP、GitHub API 和发布流程编排。 |
| `qq-release-source` | 实现上游来源端口：获取并解析 pcConfig、校验版本/资产映射、请求签名 URL、下载文件；对初始 URL、签名响应和每次重定向执行 HTTPS/主机白名单检查；校验传输完整性、SHA-256、大小、包格式及架构。 | 决定发布状态、写 Manifest、调用 GitHub API。 |
| `qq-release-github` | 实现 Release 存储端口：查询标签与 Release、创建/续传草稿、上传清单和资产、发布 Release，并读取远端资产以验证恢复条件。通过 `GITHUB_TOKEN` 使用最小权限，日志不得暴露凭证或签名 URL。 | 上游来源发现、下载/包格式校验、版本发布策略。 |
| `qq-release-app` | 依赖 core 中的端口与模型，编排每日流程：首次版本下限、必需资产集合、重试边界、幂等检查、Release/Manifest 对账和恢复；创建并管理本轮运行的临时工作目录。以明确的 `published`、`no_new_version` 或 `failed` 结果交还给 CLI。 | 直接使用 HTTP/GitHub SDK、解析进程参数或自行提交 Git。 |
| `qq-release-cli` | 唯一可执行入口 `qq-release`。解析参数和环境配置，装配 core 端口的具体适配器，调用 app；以原子写入方式更新 Manifest 和检查状态，脱敏记录日志，并将失败阶段和退出码传回工作流。 | 再实现领域策略、网络校验或发布状态机。 |

### Cargo 依赖清单

以下为每个 crate 的直接依赖；版本约束集中在根 `Cargo.toml` 的 `[workspace.dependencies]`，成员通过 `workspace = true` 引用，精确解析结果由提交的 `Cargo.lock` 固定。不得依赖其他 crate 的传递依赖来导入类型。

| Crate | workspace 内部依赖 | 直接第三方运行时依赖及用途 |
| --- | --- | --- |
| `qq-release-core` | 无 | `serde`（数据模型序列化）、`semver`（数字语义版本比较，启用 serde 支持）、`thiserror`（领域错误类型）。 |
| `qq-release-source` | `qq-release-core` | `reqwest`（官方 HTTP 请求及流式下载，关闭默认 features，仅启用 JSON、stream 和 Rustls TLS 支持）、`brotli`、`flate2`（pcConfig 响应的 source 专用有界解码）、`getrandom`（生成缓存探测 nonce）、`tokio`（异步 I/O 和文件读写）、`url`（scheme/host 解析与校验）、`serde`、`serde_json`（pcConfig 解析）、`sha2`、`hex`（SHA-256 计算和编码）、`rpm`（纯 Rust 读取 RPM 元数据）、`thiserror`、`tracing`。 |
| `qq-release-github` | `qq-release-core` | `reqwest`（GitHub REST API 和资产流）、`tokio`、`tokio-util`（以 `io` feature 将文件流式上传）、`serde`、`serde_json`（API 响应模型）、`sha2`、`hex`（远端资产摘要核验）、`thiserror`、`tracing`。 |
| `qq-release-app` | `qq-release-core` | `tokio`（有限并发与退避计时）、`tempfile`（创建和清理本轮运行的临时工作目录）、`thiserror`、`tracing`。 |
| `qq-release-cli` | `qq-release-core`、`qq-release-source`、`qq-release-github`、`qq-release-app` | `clap`（命令行参数）、`serde_json`（读写仓库 JSON 文件）、`tempfile`（临时文件加原子替换）、`time`（生成 UTC RFC 3339 检查时间）、`tokio`（runtime）、`tracing`、`tracing-subscriber`（格式化日志和环境过滤）。 |

共享依赖的 feature 范围固定如下：`serde` 启用 `derive`；`semver` 启用 `serde`；`reqwest` 关闭默认 features，只启用 JSON、流式响应和 Rustls TLS，不启用系统代理或 native TLS；`tokio` 只启用 `fs`、`io-util`、`macros`、`rt-multi-thread`、`sync`、`time`；`tokio-util` 只启用 `io`；`clap` 启用 `derive` 和 `env`；`time` 启用 `formatting`；`tracing-subscriber` 启用 `env-filter` 和 `fmt`。`rpm` 关闭默认 features，只读取 RPM header/元数据；此校验不验证 RPM 发布者签名。DEB 的 ar 容器和 AppImage 的 ELF class/machine 使用有长度边界的 Rust 解析，不额外依赖系统 `rpm`、`dpkg-deb`、`ar` 或 `curl` 可执行程序。

`wiremock` 只作为 `qq-release-source` 和 `qq-release-github` 的开发依赖，用本地 mock HTTP 服务覆盖重定向、错误状态和 API 响应；测试不访问腾讯或 GitHub 生产端点。除此之外不引入运行时 GitHub SDK、重试框架、异步 trait 宏或通用动态错误 crate：GitHub API 由 `reqwest` 调用，退避由 app 基于 Tokio timer 实现，端口用泛型静态分发。

crate 依赖只能沿以下方向流动，禁止循环依赖及来源/GitHub 适配器彼此依赖：

```text
qq-release-cli ──> qq-release-app ────────> qq-release-core
      ├──────────> qq-release-source ─────> qq-release-core
      └──────────> qq-release-github ─────> qq-release-core
```

上图中 app 通过 core 声明的端口调用适配器，CLI 负责把 `qq-release-source` 和 `qq-release-github` 注入 app；app 不依赖具体适配器。所有 workspace 成员都在根 `Cargo.toml` 注册，统一 edition、MSRV 和共享依赖声明，提交 `Cargo.lock`；本 RFC 的发布命令和 CI 均使用 `--locked`。schema/model 只定义一次，仓库级 Manifest 与 Release 级 Manifest 都由 core 中同一模型序列化生成。Rust 模块边界遵守本仓库 Rust 2018+ 文件布局要求。

临时目录由 app 创建并持有；来源端口接收目标 `Path` 并把校验后的包写入该目录，GitHub 端口从同一路径流式上传。端口仅使用标准库路径类型，不将 `tempfile` 类型泄漏到 core API。流程结束时由 app 清理目录；崩溃遗留文件仍受 runner 临时目录清理策略约束。

CLI 向工作流提供一个完整运行入口，例如：

```sh
cargo run --locked --release -p qq-release-cli -- publish \
  --manifest artifacts/manifest.json \
  --state state/last-check.json
```

`failed` 在写入失败状态后返回非零退出码。Release 已成功但本地 Manifest/状态写入或 Git 提交失败时，不回滚远端 Release；下次运行按既定恢复规则核对远端清单并补齐仓库索引。工作流必须在 CLI 失败后仍运行状态提交步骤；若 CLI 因进程终止而未能写出新状态，则提交步骤不得伪造成功状态，工作流应显式失败。

实现仓库需为该 workspace 增加 CI 检查：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --all-targets`、`cargo cop --all-targets --all-features --workspace`，以及锁文件约束下的 CLI 构建。每日发布 workflow 只构建/调用 `qq-release-cli`，不得在 YAML/shell 中复制版本判断、来源安全检查、包校验或幂等逻辑。

## 核心决策

### 1. 以统一清单作为发布目录

新增 `artifacts/manifest.json` 作为仓库级权威目录。它由发布工具生成，收录所有已发布版本、GitHub Release 标签及每个资产的身份、校验和、大小和来源。禁止人工分别维护仓库清单和 Release 清单。

每个 GitHub Release 同时附带一个仅描述该版本的软件包 `manifest.json`。该文件和仓库级目录由同一内部数据模型生成，便于只下载单个 Release 的用户独立校验。

新增 `state/last-check.json` 保存最近一次每日检查的 UTC 时间、运行结果、发现的上游版本和 GitHub Actions run 标识。该文件每次工作流运行都更新并提交，即使没有新版本。

原始 pcConfig、快照索引和下载检查报告已从仓库删除。历史下载结果表仅作为文档中的自足文字证据保留，任何历史报告都不是程序输入。

### 2. 按版本区间选择来源

- **RFC v1 新版本**：仅使用官方最新 pcConfig 发现 Linux 包，并通过官方签名接口和腾讯下载 CDN 获取。只有包文件名中解析出的版本与 pcConfig 的 `Linux.version` 一致时，才将其归入该版本。pcConfig 中残留的旧版本链接单独记为发现问题，不能冒充新版本资产。Manifest 为空时以 `3.2.35` 为首发下限，并要求 `3.2.35`、`3.2.36` 同批出现；更低版本只作为观察值，不发布。
- **历史版本**：RFC v1 不回填历史包，也不创建 `3.2.34` 及更早版本的 Release；不新增或维护历史来源登记表。未来如要回填，须先通过 RFC 修订明确版本范围、逐版本必需资产矩阵和每项来源的独立身份依据，再另行实现。
- 即使未来 RFC 纳入历史回填，第三方归档自报的 SHA-256 只能固定下载内容，不能独立证明文件来自腾讯；未能与可信官方文件摘要匹配的资产不得发布。公开归档本身也不授予本仓库再分发其资产的权利。

截至 2026-12-04，已观察到以下公开归档或候选路径。它们仅作为调查证据，不在 RFC v1 中列入来源许可名单：

| 归档来源 | 已观察到的 Linux 包覆盖 | 适用范围与限制 |
| --- | --- | --- |
| [`a1515333102/QQ-Releases` (`9.9.36+3.2.34`)](https://github.com/a1515333102/QQ-Releases/releases/tag/9.9.36%2B3.2.34) | 该 Release 附有 `3.2.34` 的 x86_64 deb/rpm/AppImage、arm64 deb/rpm/AppImage 和 loongarch64 deb；同一归档也有 `3.2.33`、`3.2.32` 的对应资产。 | 第三方 GitHub 镜像。其 `3.2.34` 的 arm64 rpm 和 x86_64 deb 与本仓库从腾讯 CDN 下载成功的 SHA-256 完全一致；这只独立核实了这两个文件。归档还附有 MIPS 文件，但文件名表明它是 `3.2.32`，不能当作 `3.2.34` 资产。 |
| [`Rodert/qq-versions`](https://github.com/Rodert/qq-versions/releases) | Release 附有 `3.2.32`、`3.2.31`、`3.2.29`、`3.2.28` 的 Linux 安装包和 `SHA256SUMS.txt`。 | 第三方 GitHub 镜像；现有 Release 列表没有 `3.2.33`、`3.2.34` 或 `3.2.30`。校验和由该归档发布，单独使用不能证明腾讯发布者身份。 |
| [腾讯 CDN beta arm64 deb](https://qqdl.gtimg.cn/qqfile/QQNT/9.9.36/beta/9ee04bef/linuxqq_3.2.34-53644_arm64.deb) | 仅 `3.2.34` arm64 deb；2026-12-04 检查为 HTTP 200。 | 腾讯 CDN 上的 beta 路径，包名含构建号 `53644`，不能直接视为稳定版 `3.2.34` 资产。其他已列出的 x86_64、arm64 rpm/AppImage 和 loongarch64 beta 路径检查为 404，因此它只能作为单项候选，登记前须验证包内版本、架构和与目标资产的关系。 |

第三方 GitHub 归档的公开可下载性不构成可信来源身份或再分发权利的证明。若未来 RFC 将这些来源纳入范围，下载时必须校验 `github.com` 到 `release-assets.githubusercontent.com` 的每次重定向，且不得保存带签名参数的临时 URL；必须固定具体仓库、Release/tag、资产文件名、大小和 SHA-256，并证明文件身份及再分发权利。报告中 `3.2.34` 的两个官方 CDN 下载摘要只核实与其字节完全匹配的两个文件，不扩展为对其他镜像资产的核实。

### 3. 明确每个版本的必需资产集

新版本的软件包清单由 pcConfig 中属于目标版本的受支持 Linux 资产构成，并以仓库中的受支持架构/格式矩阵为准。按当前 `3.2.35` 和 `3.2.36` 的证据，目标矩阵为：

| 架构 | 格式 |
| --- | --- |
| x86_64 | deb、rpm、AppImage |
| arm64 | deb、rpm、AppImage |
| loongarch64 | deb |

MIPS 不属于 RFC v1 支持矩阵。历史下载检查曾记录 MIPS URL 指向 `3.2.32` 且返回 404；不得将其归入任何更高版本。若要新增 MIPS 或其他架构，须通过 RFC 修订更新固定矩阵和验证要求。

若 pcConfig 对矩阵中的必需资产缺少 URL，或 URL 指向旧版本，不能静默略过后发布不完整版本；工作流应记录发现异常并失败，等待明确修正矩阵或来源数据。

### 4. 使用稳定标签和不可变版本

- Release 标签格式：`qq-v<版本号>`，例如 `qq-v3.2.36`。
- 每种资产分别上传，文件名采用稳定格式 `QQ_<版本>_<架构>_<格式>.<扩展名>`。Manifest 另存上游原始文件名和来源，避免本地规范化名称丢失来源信息。
- 一个已发布标签对应一个不可变版本。相同版本出现不同资产集合或不同 SHA-256 时，自动流程失败并要求人工处理；不得覆盖已发布二进制或悄悄替换清单。
- 所有必需资产完成下载、校验和远端上传校验后才发布 Release。任何必需资产失败都不允许发布部分版本。

## 固定 DoH profile、路由发现与顺序发布

探测使用固定的 RFC 8484 POST endpoint：Cloudflare `https://cloudflare-dns.com/dns-query`、Google Public DNS `https://dns.google/dns-query`、AdGuard DNS `https://dns.adguard-dns.com/dns-query` 和 DNSPod `https://doh.pub/dns-query`。前三者是必需 provider；DNSPod 作为可选观测。每个 provider 使用独立的 `(provider, 规范主机名, record type)` 视图和单次运行缓存。profile `qq-pcconfig-doh` v1 的固定种子列表只有 `qzonestyle.gtimg.cn`。它用于引入经验证的腾讯 `cloud.tc.qq.com` DNS 分支；其 CNAME 和地址答案仍按 provider/qtype 隔离并形成正常审计来源。Cloudflare 与 Google 官方文档说明其 RFC 8484 endpoint 接受 `application/dns-message` POST；AdGuard 官方列出固定 DoH endpoint，DNSPod 官方公告列出其域名 endpoint。客户端不接受 CLI、环境变量或配置文件覆写 endpoint。DNS 查询使用 ID=0、单个 IN 问题，不发送 EDNS/ECS；TLS 身份固定为 endpoint 主机，禁用代理和重定向。

`probe` 与 `publish` 都要求显式 `--address-family ipv4|ipv6|dual`，并接受可重复的 `--route-host <DNS 主机名>`。profile v1 每轮从官方主机、固定种子 `qzonestyle.gtimg.cn` 和本次合法 CLI 输入开始。合法输入支持通过 UTS #46 non-transitional/STD3 校验的 U-label/A-label；拒绝 URL、路径、端口、userinfo、IP 字面量、非法 IDNA、反斜线及超长名。规范化重复输入只查询一次，但报告保留每个原始值和去重关系。profile 种子不计为用户输入，也不写入 `used_transient_route_host`。工作流只允许人工 `workflow_dispatch` 提供额外的一次性 `route_host`，不设置该输入的默认值、不传给 cron、不持久化其值。

候选主机形成按轮次收敛的 CNAME 闭包。必需 provider 的 CNAME 和所选地址族响应中的有效 CNAME target 加入下一轮候选；DNSPod 的成功响应也可以扩展候选。所有 DNS 记录仍按 provider 与 qtype 隔离，不能跨 provider 或跨 qtype 拼接来源链。相同 `(route_host, IP)` 的多 provider 来源分别保留，但只执行一组 HTTP 矩阵。`route_host` 只用于 DNS 来源追踪；不会从 HTTP 重定向或 pcConfig 内容学习路由。

每批最多 17 个唯一规范化候选主机（官方主机加最多 16 个备用主机）；profile 种子占用一个备用主机名，手动输入和所有 CNAME target 与其共享额度。每条 CNAME 链最多 16 条边；每 provider 最多 64 个唯一 `(hostname, record_type)` 视图、四 provider 最多 256 个唯一 DoH 查询。每个唯一查询最多 3 次 HTTP 尝试，DoH 并发最多 8；wire 响应最多 65,535 字节，跨 provider 和重试累计接收实体最多 16 MiB，包含失败响应体。每批最多 16 个唯一 IP、32 条连接路由、288 个 HTTP 逻辑请求和 864 次 HTTP 尝试；HTTP 并发最多 8，每路由九项串行。单次 DoH 尝试最多 30 秒，网络探测总 deadline 为 5 分钟。查询、主机、IP、路由、响应字节或时间预算停止时，报告保留已收集证据，批次不完整，且 DNS 阶段预算停止不得启动 HTTP。

`ipv4` 的必需 DNS 类型为 A/CNAME，`ipv6` 为 AAAA/CNAME，`dual` 为 A/AAAA/CNAME。未选地址族仍会查询并记录，但只作诊断；DNSPod 的失败也只作非阻塞诊断。必需 provider 的必需视图失败、所选答案含非全球单播地址、没有安全连接路由或任何资源预算停止都会阻止批次完整。NODATA 和 NXDOMAIN 是有效 DNS 负答复，不建立连接路由；SERVFAIL、REFUSED、截断、错误问题段和畸形 wire 均为查询失败。

每条连接路由都将官方 pcConfig URL 固定到已验证 IP。URL 主机、HTTP Host、TLS SNI 和证书校验名保持为官方 `qq-web.cdn-go.cn`，不允许代理、重定向或自动 DNS 回退。`no-cache` 是请求指令，不证明 CDN 已绕过缓存或配置具有全球一致性。

每条 `(route_host, IP)` 串行执行以下九个逻辑变体。变体顺序固定；路由之间可并发。

| 序号 | `Accept-Encoding` | 缓存模式 | URL query |
| ---: | --- | --- | --- |
| 1 | `identity` | 默认 | 无新增参数 |
| 2 | `identity` | `Cache-Control: no-cache` | 无新增参数 |
| 3 | `gzip` | 默认 | 无新增参数 |
| 4 | `gzip` | `Cache-Control: no-cache` | 无新增参数 |
| 5 | `br` | 默认 | 无新增参数 |
| 6 | `br` | `Cache-Control: no-cache` | 无新增参数 |
| 7 | `gzip, deflate, br` | 默认 | 无新增参数 |
| 8 | `gzip, deflate, br` | `Cache-Control: no-cache` | 无新增参数 |
| 9 | `identity` | `Cache-Control: no-cache` | 唯一 `pcconfig_probe=<nonce>` |

第 9 项为每条连接路由生成独立的 128 位随机 nonce，以小写十六进制编码并保证本批全局唯一；随机生成失败时失败关闭，不退回计数器或时间戳。重试复用同一 nonce。官方 URL 若已包含 `pcconfig_probe` 参数则配置无效。仅接受 HTTP 200 进入响应校验；传输错误及 408、425、429、5xx 最多重试 3 次；非重试状态、3xx、最终超时、解压或校验失败均记录为该矩阵项失败。一个变体失败后继续其余变体，除非达到整体截止时间或资源上限。

pcConfig client 保持 workspace 的 reqwest feature 集合不变，并关闭 reqwest 自动解压。source crate 使用独立的 Brotli 和 zlib/gzip 解码器，显式处理 `identity`、`gzip`、HTTP zlib `deflate` 和 `br`；拒绝未知或多层编码、畸形流及 raw-deflate 回退。每份压缩实体和解压 JSON 均最多 2 MiB；每批接收实体和保留的解压 JSON 各最多 64 MiB。若存在 `Content-Length`，其值必须等于实际收到的压缩实体字节数。每份 JSON 最多 100,000 个值节点、深度最多 64；来源 URL 最多 4 KiB、文件名最多 255 字节。重复 JSON key、JSON 解析、版本/日期、完整 7 项资产矩阵、文件名和来源校验均针对解压后的字节执行。

每个有效响应都独立保留，不按版本或摘要折叠。报告观测含稳定 ID、规范路由主机、固定连接 IP、矩阵序号、Accept-Encoding、缓存模式、可选 nonce、状态、原始 Content-Encoding、压缩和解压大小、版本、更新时间、解压 JSON 原始字节的 SHA-256、解析快照和响应头白名单。完整解压 JSON 按稳定 ID 写入报告目录的 `responses/`，不内嵌在报告 JSON 中。响应头仅允许 `Content-Type`、`Content-Length`、`Age`、`Cache-Control`、`Expires`、`ETag`、`Last-Modified`、`Vary`、`Via`、`X-Cache`、`CF-Cache-Status`，单值最多 1 KiB；不保留 `Set-Cookie`、`Location`、认证信息或任意其他响应头。

`ProbeBatch` 包含 profile/scope、输入、DNS views、路由来源链、有效观测、分级诊断、脱敏失败、同版本冲突和资源停止原因。完整性从证据推导：必需 provider 的闭包内所有必需 view 完成、选定地址族至少有一条安全路由、每条唯一连接路由的 9 项均有效，且没有阻塞失败、冲突或预算停止。DNSPod 与未选地址族的失败是非阻塞诊断。核心核对 provider endpoint、DNS flags/RCODE、来源 view/RR/CNAME link、矩阵序号、Accept-Encoding、缓存模式、nonce 形态及稳定 observation ID，调用方不能设置 `complete=true`。同版本冲突在版本筛选前对所有观测检测，包括低于首发下限或 Manifest 基线的版本；比较重复 key 检查后的完整 JSON 结构及解析快照。普通 DNS、HTTP、解压和来源解析失败返回不完整批次以保留部分证据。

只有完整且无冲突的批次进入 `ReleasePolicy`。策略先校验所有有效配置，再收集并排序 `observed_versions`，然后筛选发布候选：空 Manifest 要求 `3.2.35` 和 `3.2.36`，低于 `3.2.35` 的版本仅观察、不发布；非空 Manifest 只考虑高于最新版本的候选。publish 先预检 Manifest、state、报告路径和 CLI 输入，再读取并校验 Manifest，创建不发请求的 source client 并运行一次 DNS/HTTP 探测。CLI 必须先原子写出完整或部分报告，再判断批次完整性；报告写成功且批次完整后才创建 GitHub store 或调用 publisher。报告失败或不完整探测都不能触碰 GitHub、签名、下载或 Release 写入，并尽力写入 `failed` 状态。

独立只读命令 `qq-release probe --output <目录> --address-family <ipv4|ipv6|dual> [--route-host <DNS 主机名> ...]` 只调用 pcConfig 探测端口，不创建 GitHub store。输出目标必须不存在；在目标同一父目录的私有 staging directory 中写入响应和 schema v1 报告，逐文件 flush/sync 后原子 rename 整个目录。报告含 scope、输入、DNS views、来源链、观测、分级诊断、失败、冲突、停止原因和完整性；只包含响应文件引用与摘要，且不提供反序列化或导入路径。目标已存在、路由参数无效或超预算时不联网。探测已开始后，即使批次不完整也先保存部分报告，再以非零退出码结束。

所有完整配置先校验后，应用层审计 Manifest 与远端标签/Release。候选按语义版本升序逐一完成；某版本失败后停止更高版本的签名请求、下载和 Release 写入。状态 schema v1 使用 `observed_versions`、`published_versions`、`latest_published_version`、`provider_profile`、`address_family` 和 `used_transient_route_host`；不保存 route-host 字符串、DNS 答案或报告。发现整体失败时 observed 数组为空。workflow 仍单次调用 CLI，并在 CLI 失败后提交其实际写出的状态和 Manifest，不自行推导版本。

## Artifact Manifest 格式

仓库级 `artifacts/manifest.json` 至少包含以下字段：

```json
{
  "schema_version": 1,
  "application": "QQ Linux",
  "latest_version": "3.2.36",
  "releases": [
    {
      "version": "3.2.36",
      "tag": "qq-v3.2.36",
      "published_at": "2026-12-04T03:17:00Z",
      "source_policy": "official-pcconfig",
      "source_config": {
        "url": "https://qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/pcConfig.json",
        "version": "3.2.36",
        "update_date": "2026-12-02"
      },
      "artifacts": [
        {
          "name": "QQ_3.2.36_x86_64_deb.deb",
          "upstream_filename": "QQ_3.2.36_261202_amd64_01.deb",
          "architecture": "x86_64",
          "format": "deb",
          "size": 189027264,
          "sha256": "<64 位小写十六进制摘要>",
          "source_url": "https://qqdl.gtimg.cn/…",
          "release_asset_url": "https://github.com/shaogme/qq-linux-pkgs/releases/download/qq-v3.2.36/QQ_3.2.36_x86_64_deb.deb"
        }
      ]
    }
  ]
}
```

以上 JSON 是字段示意；摘要和 URL 省略号都是示例，不能原样出现在生成的正式清单中。实际生成文件要求：

- `schema_version` 为必需字段；客户端不支持的主版本应拒绝解析。
- `latest_version` 必须指向 `releases` 中已发布的最高语义版本；版本比较按数字段比较，不能按字符串字典序比较。
- 每项资产唯一键为版本、架构和格式组合；文件名不能冲突。
- `sha256` 是对 Release 上传字节完整计算所得的 64 位小写十六进制摘要，`size` 是同一文件的字节数。
- `source_url` 只能是去除签名参数后的规范上游地址。不得存储签名 URL 或令牌。
- Release 内清单包含对应版本的相同资产字段，但可省略仓库级版本索引。
- GitHub 草稿资产的 `browser_download_url` 可能使用 `untagged-<20 位小写十六进制>` 临时引用。适配器只在已确认的草稿 Release 中接受该引用，并将资产 URL 规范化为目标 `qq-v<版本>` 标签路径；不得把临时引用写入清单。已发布 Release 必须返回与目标标签匹配的下载路径。
- Manifest 按固定字段顺序和 UTF-8 JSON 格式生成，并以换行结束，以便审阅和比较。

## 每日工作流

新增 `.github/workflows/publish-qq.yml`，仅由每日 cron 和 `workflow_dispatch` 触发。每日计划使用 UTC 时区。profile v1 的固定路由种子由 CLI 自动加入；手动触发可额外提供一个无默认值的一次性 `route_host`，cron 不传入该值；它不打印、不写入 GitHub output/state，也不持久化。工作流应串行执行同一发布任务（concurrency group `qq-release-publisher`，不取消正在运行的任务），避免并发运行重复创建 Release。仓库规则必须允许该 workflow 的 GitHub Actions 身份直接向默认分支推送 `state/last-check.json` 和 `artifacts/manifest.json`；若分支规则要求人工审核 PR 且未给该身份明确的受限绕过权限，不得启用工作流。

建议的处理顺序：

1. 使用最小权限检出默认分支，通过锁文件约束构建 `qq-release-cli`。
2. CLI 捕获运行元数据，预检 Manifest/state/报告路径和 CLI 输入，再读取并校验 Artifact Manifest，然后创建不发网络请求的 source client。探测完成前不得创建 GitHub store 或调用 publisher。
3. CLI 在 `$RUNNER_TEMP` 下选择唯一且尚不存在的报告目录，准备其父目录并传入 `--probe-report`。完整执行四个 provider 的 DNS 阶段、同运行缓存和资源预算检查；必需视图失败时记录脱敏证据并继续收集可用视图，预算超限时不得启动任何 HTTP 矩阵。
4. 对全部安全连接路由并发执行九项缓存/编码矩阵，同一路由串行。所有请求固定官方 URL 主机、HTTP Host、TLS SNI 和证书身份，禁用代理及任何重定向。普通 DNS/HTTP/解压/来源失败保留部分观测并使批次不完整。
5. 无论批次完整与否，CLI 都先原子写入 schema v1 报告。只有报告写入成功且批次完整、无冲突时才进入版本策略。对所有版本配置先校验，再按语义版本筛选；低于 `3.2.35` 的版本仅作为观察值。空 Manifest 必须同时包含 `3.2.35` 与 `3.2.36`；非空 Manifest 只考虑高于 `latest_version` 的候选。
6. 探测与筛选成功后，审计 Manifest 已索引的 Release，并对候选执行只读远端 tag/Release 检查。已发布但未索引的 Release 只有在 Release manifest、资产名称/大小/摘要及当前来源快照核验一致后才可恢复；远端冲突在签名或下载前失败。
7. Rust app 按语义版本升序逐项调用来源端口下载资产；每项均校验版本、架构、格式、来源和传输完整性。每个文件检查 HTTP 200、`Content-Length`（若提供）、SHA-256 和格式结构；DEB 检查 ar 成员，AppImage 检查 ELF 位数和架构，RPM 检查 header 及包内版本/架构，不验证发布者签名。RPM 的 `Version` 必须等于发现版本，或为该版本后接下划线和纯数字的腾讯内部构建号，例如 `3.2.35_54395` 对应发现版本 `3.2.35`。临时目录由 app 持有。
8. 将该版本全部资产及 `manifest.json` 上传到 GitHub Release 草稿；核验远端资产后才发布。每完成一个版本并确认远端成功后，才更新运行中的 Artifact Manifest 和 `published_versions`。后续版本失败时，保留此前完成的 Manifest 更新并写出 `failed` 状态。
9. 报告目录在 `always()` 清理步骤中删除，不上传或提交报告 artifact。最终状态更新步骤必须在主处理步骤失败时仍运行。主流程成功时提交 Manifest 与检查状态；无新版本时仅更新检查状态。主流程失败时提交 CLI 已成功更新的 Manifest（若此前版本已完成）和 `failed` 状态，不把未完成版本写入 Manifest。若状态文件无法推送，工作流必须失败并输出可操作错误。

主流程仅需要 `contents: write` 权限来创建 Release 并提交状态/清单。不要使用个人访问令牌。工作流不得因状态文件提交而触发自身循环：触发器不包含 `push`，或明确排除机器人状态提交。

## 状态文件

`state/last-check.json` 格式示意：

```json
{
  "schema_version": 1,
  "checked_at": "2026-12-04T03:17:00Z",
  "status": "no_new_version",
  "provider_profile": { "id": "qq-pcconfig-doh", "version": 1 },
  "address_family": "ipv4",
  "used_transient_route_host": false,
  "observed_versions": ["3.2.35", "3.2.36"],
  "published_versions": [],
  "latest_published_version": "3.2.36",
  "workflow_run": "123456789"
}
```

`status` 取值为 `published`、`no_new_version` 或 `failed`。schema v1 要求固定 `provider_profile`、地址族和 `used_transient_route_host`；后者只表示本次至少一个合法用户 route-host 输入通过预检，不保存输入值，profile 固定种子不计入。状态不含 DNS 答案或探测报告。程序只接受 schema_version 为 1 的状态文件。失败时增加 `failed_stage` 和简短错误摘要，不包含签名 URL、访问令牌或不必要的响应正文。每次运行都以 UTC 时间更新该文件，提交信息包含 UTC 日期和状态，例如 `chore: record QQ release check 2026-12-04`。更新文件不是仅写入 Action 日志的 heartbeat；必须推送到默认分支。

如果工作流因 GitHub 平台错误、令牌失效、分支规则拒绝或 runner 在执行状态更新前终止，则无法保证本轮状态提交。此类故障应在 Actions 中显式失败，并通过 `workflow_dispatch` 提供恢复入口。仓库管理员须在启用前配置默认分支规则，让运行 workflow 的 GitHub Actions 身份可以直接提交状态文件和 Manifest；此项未配置时不得启用每日任务。

## 重试、幂等和恢复

- 下载仅对网络超时、HTTP 408/425/429/5xx 等临时错误进行有限次数退避重试；确定性 4xx、版本不匹配、格式错误或哈希不匹配不重试或不绕过。
- GitHub 资产上传对连接/超时错误和 HTTP 408/425/429/5xx 最多尝试 3 次。每次重试前重新检查草稿 Release；[GitHub 文档说明 502 可能留下空的 `starter` 资产](https://docs.github.com/en/rest/releases/assets#upload-a-release-asset)，只删除这种明确未完成的资产再重试。其他同名资产必须读取远端字节并核对大小和 SHA-256，一致才复用，不一致则失败。HTTP 409/422 也先检查同名资产以恢复可能已成功但响应丢失的上传，不重放确定性失败。
- 运行开始时同时检查仓库级 Manifest、`qq-v<版本>` 标签和 GitHub Release。
- GitHub 按 Tag 查询接口只返回已发布 Release；查找草稿时使用带认证的 Release 列表并按页匹配 Tag。
- 草稿 Release 在 `draft=true` 期间可能尚无可查询的 Git tag ref，且资产下载 URL 可能使用 GitHub 的 `untagged-<hash>` 路径。仅当 Release API 返回的 `tag_name` 与请求标签完全一致时，允许此草稿状态；仍须校验资产仓库路径、名称和内容。发布前将经校验的草稿资产映射到规范标签路径并确认必需资产集合完整，再将 Release 更新为非草稿。发布响应必须确认非草稿，之后回读 Release、Git tag ref 和资产；非草稿 Release 缺少 tag ref 仍视为远端状态损坏。
- 若 Release 已发布而仓库 Manifest 尚未记录该版本，读取 Release 内清单并校验资产名称、大小和摘要；完全一致时补写仓库 Manifest，不重新上传。任一差异则停止并标记需人工修复。
- 若同名草稿 Release 存在，只有清单和当前构建完全一致时才能续传；不匹配则失败并保留诊断信息，不自动覆盖。
- 若仓库 Manifest 声称版本已发布但 Release 或标签缺失，记录状态不一致并停止自动发布，避免目录静默分叉。
- SHA-256 和大小必须在下载前后及清单生成时保持一致；所有临时包和签名 URL 在 job 结束后清理。

GitHub Release API 和默认分支提交无法组成一个原子事务。因此上述步骤把“Release 已发布但仓库索引未更新”定义为可自动修复的唯一中间态；其他不一致状态均失败关闭。

## 历史版本范围

RFC v1 不批量回填启用时点之前的版本，不创建历史 Release，也不为旧版本维护来源登记表。首次运行必须将同批发现并验证的 `3.2.35` 与 `3.2.36` 作为种子版本依序发布；低于 `3.2.35` 的版本不发布。后续只发布高于 Manifest 最新版本的新版本，不要求候选版本连续。Manifest 的完整性是指“本仓库通过该流程已发布的全部版本”，不表示收录了腾讯全部历史版本。

这一范围选择关闭历史来源信任、历史资产矩阵及版本缺口问题：历史来源候选表中的第三方归档、beta 下载和快照摘要均不用于 v1 发布。若后续要回填任一历史版本，必须先修订本 RFC，明确逐版本完整资产集合、官方来源或独立内容核验依据和恢复方式；不得用邻近版本代替缺失资产，也不得因来源可下载而默认为可信。

## 安全、完整性与再分发

- 所有下载 URL 必须使用 HTTPS，并在解析签名接口返回值和每次重定向时检查最终主机是否在对应版本来源策略的许可名单内。不得因为签名接口返回 URL 就信任任意主机。
- RFC v1 只许可腾讯官方 pcConfig、签名接口和下载 CDN 主机。不得配置第三方历史镜像，也不允许历史版本自动降级到实时地址。
- 不打印签名下载 URL、URL 查询参数、令牌或完整敏感响应。只记录规范地址、域名、HTTP 状态、文件大小和摘要。
- 官方 pcConfig 当前没有预期 SHA-256。对新包，HTTPS 官方来源、下载完整性及结构校验提供发布门槛；计算出的 SHA-256 用于后续固定内容和验证下载，不声称证明发布者身份。
- 对历史包，必须在登记时固定预期摘要并记录可审查来源。仅由不受信任镜像下载后自行计算摘要，不能满足信任要求。
- 使用 GitHub Actions `GITHUB_TOKEN`、最小必要权限和固定版本的 Action；禁止工作流执行来源包内的脚本。

## 失败处理

| 故障 | 行为 |
| --- | --- |
| 任一必需 DoH view 失败、pcConfig 矩阵失败、响应无效、版本冲突，或空 Manifest 缺少首发种子版本 | 不发布新版本；提交 `failed` 检查状态 |
| DNSPod 或未选地址族 DNS view 失败 | 写入非阻塞诊断；其余必需证据完整时可继续 |
| 完整发现批次中没有高于 Manifest 基线的版本 | 不下载包；更新为 `no_new_version` |
| 必需包缺失、旧版本 URL、未许可主机或来源登记缺项 | 不创建 Release；更新为 `failed`，列明资产键 |
| 下载不完整、摘要不匹配或格式/架构不符 | 不创建 Release；更新为 `failed` |
| Release 上传/发布失败 | 不更新成功的仓库级版本目录；保留可恢复草稿状态并记录失败 |
| Release 已发布但仓库提交失败 | 工作流失败；下一次运行校验 Release 清单后补写目录 |
| 每日状态提交失败 | 工作流失败并报警；可通过手动触发恢复 |

任何失败都不能通过写入“已发布”记录来伪装成功；但失败检查时间仍需提交，以区分“没有新版本”和“检查本身失败”。

## 验收条件

实现满足以下条件后可启用自动发布：

1. 每日 cron 和手动触发均能执行同一发布逻辑，并且并发运行不会产生重复 Release。
2. 无新版本、成功发布、上游失败及校验失败四种路径都会写入并推送检查时间状态。
3. 新版本必需资产集完整且逐项通过下载、大小、SHA-256 和格式/架构校验后才发布。
4. 每个 Release 有版本级清单；仓库级 Manifest 与 Release 资产摘要一致，且包含所有已发布版本。
5. 重跑已发布版本不会重复上传或覆盖资产；Release 与仓库目录不一致时会失败关闭或按定义的恢复步骤修复。
6. v1 不回填启用时点之前的版本；Manifest 仅承诺完整列出本仓库通过该流程已发布的版本。
7. 腾讯当前 feed 中的旧 MIPS 链接不会被归入更高版本，MIPS 不属于 v1 支持矩阵。
8. 默认分支规则允许该 workflow 身份提交状态文件和 Manifest；工作流权限、Action 固定版本、下载主机白名单和签名 URL 清理均已配置。
9. Rust workspace 的 core、source、GitHub 适配器、app 和 CLI crate 依赖方向符合本 RFC；发布逻辑只存在于 Rust crate 中，且工作流用锁文件构建可执行程序。
10. Workspace CI 通过格式检查、Clippy、全 workspace 测试、`cargo cop --all-targets --all-features --workspace` 和锁文件约束的 CLI 构建。
11. 四 provider 固定 RFC 8484 POST profile、DNS wire parser、同轮缓存与 CNAME 闭包都有本地 mock 覆盖；不得访问生产 DNS、腾讯或 GitHub。
12. 地址族 `ipv4`、`ipv6`、`dual`、DNS 视图隔离、必需/可选失败语义、未选地址族诊断和非全球地址阻断符合本文规则。
13. DNS 预算符合 17 主机、16 条 CNAME 边、每 provider 64/全批 256 个唯一查询、65,535 字节单响应和 16 MiB 累计响应上限；总预算停止时不启动 HTTP 矩阵。HTTP 预算为 16 唯一 IP、32 路由、288 逻辑请求和 864 次尝试。
14. 每条连接路由恰有九个缓存/编码变体，批次完整性校验 DNS 来源链、矩阵 metadata、nonce、固定 URL/Host/SNI/IP、代理禁用和禁止重定向。pcConfig 有界解码、Content-Length、重复 JSON key、大小限制及响应头白名单均有覆盖。
15. 报告 schema v1 仅写，包含 scope、输入、DNS views、来源链、诊断和完整性；报告目录在同父目录 staging 后原子发布，publish 报告位于 `$RUNNER_TEMP`，失败时清理。状态 schema v1 不含 route-host 字符串或 DNS 答案。
16. workflow cron 不传 `route_host`；dispatch 输入无默认值、不打印、不持久化。报告写成功且探测完整前不得访问 GitHub；README、CLI 帮助、workflow 和合成 fixture 均与本文一致。

## 已关闭的待决事项

| 事项 | RFC v1 决策 | 启用前/后续动作 |
| --- | --- | --- |
| 历史来源及其信任依据 | 不将第三方归档纳入 v1 来源范围，不回填历史版本。 | 如需历史回填，先修订 RFC。 |
| 资产范围和 MIPS | 不回填首轮版本以下的历史矩阵；v1 固定为 x86_64（deb/rpm/AppImage）、arm64（deb/rpm/AppImage）、loongarch64（deb）。MIPS 不受支持。一次性首发批次包含已验证的 `3.2.35` 和 `3.2.36`。 | 新增历史版本或架构必须经 RFC 修订。 |
| 默认分支设置 | 采用 Actions 身份直接提交检查状态和 Manifest 的设计。 | 仓库管理员须在启用工作流前授予该身份所需的默认分支写入权限；配置未完成时不启用每日发布。 |
