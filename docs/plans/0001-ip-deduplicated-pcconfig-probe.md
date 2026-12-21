# pcConfig HTTP 探测按 IP 去重实施计划

- **方案状态**：已采用
- **实施状态**：已实施
- **日期**：2026-12-21
- **相关问题**：运行 `2026-12-20T09:26:56Z` 的探测发现 56 个 `(route_host, IP)` 组合，超过当前 32 条连接路由预算；DNS 阶段完整，但 HTTP 阶段未启动。

## 目标

保留 DNS 对每个候选主机、provider 和地址的完整来源证据，同时减少多个路由主机指向同一 IP 时的重复 HTTP 请求。探测仍需完整验证所有可用路由关联；不得截断路由或把部分批次当作完整批次发布。

HTTP 请求继续使用官方 pcConfig URL、HTTP Host、TLS SNI 和证书验证名，并继续固定到探测所得 IP。`route_host` 只代表 DNS 来源关联，不成为 HTTP 请求的主机名。

## 采用的工作模型

### 1. 将 HTTP 目标与 DNS 路由关联分开

DNS 结果继续形成 `(route_host, IP)` 关联，并保留关联上的所有 provider、view、record 和 CNAME 来源。HTTP 工作计划按 IP 聚合这些关联：

- 每个不同 IP 执行矩阵序号 1–8 各一次。这八项只取决于官方 URL、目标 IP、缓存模式和编码；同 IP 的多个 `route_host` 不会改变这些请求。
- 每个 `(route_host, IP)` 关联单独执行矩阵序号 9，并保留该关联自己的唯一 128 位随机 nonce。重试沿用同一 nonce。
- 序号 1–8 的观测显式列出该 IP 覆盖的规范化路由主机集合；序号 9 的观测只列出对应的一个路由主机。
- 所有实际 HTTP 失败仍写入部分报告。共享序号失败按 IP 及其关联主机集合归属；序号 9 失败按单个关联归属。

这会改变“每条连接路由均独立执行九项”的旧统计口径，但保留每个 IP 的八项缓存/编码矩阵和每个路由关联的 nonce 检查。不同 IP 仍独立执行完整证据覆盖。

### 2. 预算与请求数

候选主机上限 17、唯一 IP 上限 16、每响应 2 MiB、压缩/解压批次各 64 MiB、HTTP 并发 8、每请求最多 3 次尝试、全局 5 分钟 deadline 均保持不变。

连接路由不再以 32 作为 HTTP 请求上限。其可验证上限由候选主机和唯一 IP 的乘积导出：最多 `17 × 16 = 272` 个 `(route_host, IP)` 关联。按采用的工作模型，逻辑 HTTP 请求数为：

```text
8 × distinct_ip_count + route_association_count
```

全批最多 `8 × 16 + 272 = 400` 个逻辑请求和 1,200 次 HTTP 尝试。现有失败批次有 56 个关联、最多 16 个 IP，因此最多需要 `8 × 16 + 56 = 184` 个逻辑请求和 552 次尝试，低于新预算。

在代码中用共享预算常量表达 IP、路由关联和逻辑请求上限，避免 source 与 core 各自维护互不一致的数字。所有计数使用 checked/saturating arithmetic；预算检查仍须在 HTTP 请求启动前完成。若请求计划超过上限，批次失败关闭并保留完整 DNS 路由证据。

## 完整性和证据模型

### 观测模型

调整 `ProbeObservation`，让一个共享观测能无歧义地表示多个路由关联：

- 添加规范化、排序且无重复的 `route_hosts` 集合；弃用单一 `route_host` 对共享序号 1–8 观测的表示。
- 稳定 ID 对序号 1–8 以 `(IP, 序号)` 为键；序号 9 以 `(route_host, IP, 序号)` 为键。编码使用无歧义分隔或结构化字段，不能依赖未转义字符串拼接。
- 保留 `connected_ip`、矩阵序号、nonce、原始 JSON、哈希、解析快照和允许的响应头字段。
- `ProbeConflict` 仍指向两个 observation ID；冲突判断继续覆盖批次中的所有有效 HTTP 观测。

### 完整批次校验

更新 `ProbeBatch::is_complete` 与证据 validator，使完整性由下列条件共同决定：

1. DNS profile、必需 view、CNAME 来源链、全局单播地址和诊断语义沿用现有检查。
2. 每个 route/IP 关联都至少有合法 DNS 来源，且列入对应 IP 的序号 1–8 观测覆盖集合。
3. 每个不同 IP 的序号 1–8 各有且仅有一条有效观测。
4. 每个 route/IP 关联的序号 9 各有且仅有一条有效观测；nonce 是小写 32 字符十六进制、全批唯一，重试不改变 nonce。
5. 观测路由集合与 DNS route/IP 关联完全一致；禁止遗漏、伪造、重复、未排序或多余关联。
6. 实际有效观测数为 `8 × distinct_ip_count + route_association_count`，且无阻塞失败、冲突、预算停止、字节上限或 deadline 停止。

`dns_is_complete` 继续只判定 DNS 证据阶段，不将 HTTP 请求预算计入 DNS 完成状态。

## 实施步骤

### 阶段 A：定义共享预算和证据身份

1. 在 `qq-release-core` 的现有领域常量位置定义最大 IP 数、最大 route/IP 关联数、共享变体数、每关联 nonce 变体数和最大逻辑 HTTP 请求数。最大关联数由 17 个候选主机与 16 个 IP 推导；最大请求数由工作模型推导。
2. 增加预算版本常量，并将 `ProbeScope.budget_version` 从 1 改为 2。DNS profile ID/version 保持不变，因为 provider 和 DNS 查询 profile 没有改变。
3. 修改 `ProbeObservation`、`ProbeObservationData`、构造器、访问器、稳定 ID 和 JSON 完整性检查，以显式表达共享路由主机集合及两类身份键。
4. 修改 `ProbeFailure` 的路由归属表达，使共享 IP 失败能保留全部关联主机，同时不把一个失败误报成多个独立 HTTP 请求。

涉及文件：`crates/qq-release-core/src/domain.rs`、`probe.rs`、`probe/validation.rs`、`crates/qq-release-core/src/lib.rs`。

### 阶段 B：生成按 IP 聚合的 HTTP 计划

1. 保持 DoH route/source 聚合逻辑；在 `edge.rs` 从现有 routes 构造具名计划对象，按 IP 聚合排序后的 route hosts 和来源关联。
2. 预检唯一 IP 数、route/IP 关联数及 `8 × IP + associations` 请求数。预检失败时不得创建 HTTP tasks。
3. 将矩阵执行拆成两种明确工作：每 IP 的序号 1–8 共享工作，以及每 route/IP 的序号 9 nonce 工作。每个逻辑请求获得全局 HTTP semaphore permit，最多 8 个并发；重试、请求超时、解压和响应校验策略沿用现有实现。
4. 所有 worker 使用同一官方 endpoint host 并固定到计划中的 IP；请求代码不得把 route host 用作 URL、Host 或 SNI。
5. 汇总结果时按稳定 ID 排序，保留所有 DNS route/source 关联和所有有效 HTTP 观测。

涉及文件：`crates/qq-release-source/src/edge.rs`、`matrix.rs`。`doh.rs` 和 `doh/routes.rs` 的 DNS 查询与来源构造语义保持不变，只有 budget version 需要改为 2。

### 阶段 C：校验、报告与进度遥测

1. 依照“完整性和证据模型”更新 core validator 与 `is_complete`，包括精确观测覆盖、共享路由集合及稳定 ID 校验。
2. 将矩阵进度从含糊的 `completed_connection_routes/total_connection_routes` 改为分别表达 HTTP 目标 IP 数和 route/IP 关联 nonce 检查数；summary 同时给出两个总数、实际请求数、观测数和停止原因。
3. 更新 `ProgressEvent`、source 事件产生处和 CLI trace 输出。普通 workflow 日志只增加计数，不输出完整 route host、IP 或 nonce。
4. CLI 探测报告 schema 升至 2。报告中的 observation 包含 `route_hosts` 关联集合，responses 目录按新的 observation ID 命名。
5. 检查 app 只从 observations 提取版本快照的逻辑，确保共享响应仍按版本去重、冲突仍在版本筛选前处理。

涉及文件：`crates/qq-release-core/src/progress.rs`、`crates/qq-release-source/src/edge.rs`、`crates/qq-release-source/src/matrix.rs`、`crates/qq-release-cli/src/support.rs`、`crates/qq-release-cli/src/cli.rs`、`crates/qq-release-app/src/publisher.rs`（仅在消费模型确有需要时修改）。

### 阶段 D：同步测试数据和规范文档

1. 更新 core、source、app、CLI 中所有 `ProbeObservationData`、`ProbeFailureData`、scope budget version、进度字段和报告 schema fixture。
2. 在新测试中覆盖：
   - 同 IP 两个 route hosts：序号 1–8 只请求一组，产生两个不同序号 9 nonce 请求；共享观测列出两个 host。
   - 不同 IP：各自拥有完整序号 1–8 矩阵。
   - 多 provider 对同一 host/IP 的来源保留，但不增加重复 HTTP 工作。
   - 每 IP 共享变体缺失、route association 缺 nonce 观测、伪造/遗漏关联、重复 ID/nonce、冲突、重试复用 nonce和失败归属均使 validator 得到预期结果。
   - 16 IP 与 272 associations 的边界合法并恰好计划 400 个请求；17 IP 或超过 association/request 预算时 HTTP 不启动。
   - 56 associations、最多 16 IP 的回归案例不再因 32 条路由预算失败；DNS 失败、非全球地址、响应大小、并发及 deadline 行为不变。
3. 新增 RFC 0002 记录按 IP 复用矩阵的语义，并明确替代 RFC 0001 中“每个 route/IP 均执行九项”的预算和完整性条款；不要静默改写已实施 RFC 的历史决策。
4. 更新 README 探测描述、预算数字、报告 schema 版本和完整性定义。状态文件 schema v1 不变，workflow 的 publish 参数及单次 CLI 调用不变。

涉及测试：`crates/qq-release-core/src/tests.rs`、`crates/qq-release-core/src/tests/probe.rs`、`crates/qq-release-source/src/client.rs` 及 source matrix/edge 相关测试、`crates/qq-release-app/src/tests.rs`、`crates/qq-release-cli/src/cli.rs` 和 `support.rs`。

## 不在本方案范围内

- 不扩大 DNS DoH 查询、provider、候选主机、CNAME 链、DNS 响应字节预算或 profile 种子。
- 不弱化必须 DNS view、非全球地址阻断、冲突检查、每响应大小限制或全批字节限制。
- 不截断路由、选择性忽略某些来源，或让不完整批次进入发布流程。
- 不改变版本策略、GitHub 发布流程、状态 schema v1 或工作流触发方式。
- 不在没有 deadline 实测数据前增加 5 分钟网络截止时间或 HTTP 并发上限。

## 完成标准

- 56 个 route/IP 关联且不超过 16 个不同 IP 时，HTTP 计划规模不超过 184 个逻辑请求，不因旧 32 条连接路由上限失败。
- 每 IP 的共享序号 1–8、每关联独立序号 9 nonce 均能通过 core 完整性校验；任何缺项或冲突仍阻断发布。
- source 和 core 使用同一组预算定义；进度日志能区分 IP 目标和 route/IP 关联计数。
- 报告 schema 2、budget version 2、README 和 RFC 0002 对行为与数字描述一致；状态 schema v1 保持兼容。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --all-targets`、CLI release build 和 `cargo cop --all-targets --all-features --workspace` 均通过后，才提交实现。
