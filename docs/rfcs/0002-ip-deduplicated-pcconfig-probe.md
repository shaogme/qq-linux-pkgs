# RFC 0002：pcConfig HTTP 探测按 IP 去重

- **状态**：已采用
- **实施状态**：已实施
- **日期**：2026-12-21
- **依赖**：RFC 0001 的固定 DoH profile、官方 HTTP 身份、响应校验和发布门禁继续有效

## 背景

RFC 0001 为每条 `(route_host, IP)` 连接路由执行完整九项 HTTP 矩阵。实际 DNS 结果可能让多个规范化 route host 指向同一 IP；矩阵序号 1–8 只依赖官方 URL、IP、缓存模式和编码，因此这些路由会重复请求同一目标。旧 32 条连接路由上限会在 HTTP 启动前阻断仍处于 DNS 预算范围内的完整批次。

本 RFC 将 HTTP 目标 IP 与 DNS route/IP 来源关联分开。DNS 来源证据仍逐关联保留，HTTP 工作按 IP 复用不带 nonce 的矩阵。

## 决策

### HTTP 工作计划

- 每个不同 IP 执行矩阵序号 1–8 各一次。
- 每个 `(route_host, IP)` 关联执行矩阵序号 9 一次，使用该关联独有的 128 位随机 nonce。nonce 以小写 32 字符十六进制编码，全批唯一；重试沿用原 nonce。
- 所有请求继续使用官方 pcConfig URL、HTTP Host、TLS SNI 和证书校验名，并固定连接到计划中的 IP。`route_host` 只表示 DNS 来源关联。
- HTTP 并发最多 8，每个逻辑请求最多 3 次尝试，网络总 deadline 为 5 分钟。单响应最多 2 MiB，压缩和解压批次各最多 64 MiB。
- 不截断路由，不发布部分批次。任何请求、证据或资源失败都保留已完成观测，并阻止批次完整。

### 预算

候选主机最多 17 个、唯一 IP 最多 16 个。route/IP 关联最多为 `17 × 16 = 272`。逻辑 HTTP 请求数为：

```text
8 × distinct_ip_count + route_association_count
```

全批最多 `8 × 16 + 272 = 400` 个逻辑请求和 1,200 次 HTTP 尝试。56 个 route/IP 关联且最多 16 个 IP 时最多 184 个逻辑请求和 552 次尝试。IP、关联和请求上限由 `qq-release-core` 的共享常量定义，source 和 core 使用同一组值；计数溢出按预算失败关闭。全部预算在启动 HTTP worker 前检查。

### 观测和稳定身份

观测使用规范化、严格排序且无重复的 `route_hosts` 字段：

- 序号 1–8 观测列出目标 IP 覆盖的全部 route host。稳定 ID 只以 `(IP, 序号)` 为身份键。
- 序号 9 观测只列出一个 route host。稳定 ID 以 `(route_host, IP, 序号)` 为身份键。
- ID 输入使用结构化、长度前缀编码；不依赖未经转义的字符串连接。
- 继续保留连接 IP、矩阵 metadata、nonce、原始 JSON、摘要、解析快照和响应头白名单。
- 每个有效响应都保留为独立观测。冲突检查仍在全部有效观测上执行，并在版本筛选前阻断发布。

失败的 `route_hosts` 表示实际 HTTP 工作归属：共享序号失败列出该 IP 的完整路由集合，nonce 失败只列出单个关联。一个共享 HTTP 失败只记录为一个失败事件。

### 完整批次条件

完整批次需要同时满足：

1. RFC 0001 的 DNS profile、必需 view、CNAME 来源链、全局单播地址及诊断条件通过。
2. 每个 route/IP 关联有至少一条合法 DNS 来源；其 route host 必须出现在该 IP 的序号 1–8 观测集合内。
3. 每个不同 IP 的序号 1–8 各有且仅有一条有效观测，且其 `route_hosts` 与 DNS 路由集合完全一致。
4. 每个 route/IP 关联的序号 9 各有且仅有一条有效观测；nonce 合法、全批唯一。
5. 观测数量恰好为 `8 × distinct_ip_count + route_association_count`，没有重复或额外身份。
6. 没有阻塞失败、冲突、预算停止、字节上限或 deadline 停止。

`dns_is_complete` 只验证 DNS 证据，不把 HTTP IP/关联/请求预算算入 DNS 阶段。

### 进度和报告

HTTP 进度分别报告已完成/总 IP target、已完成/总 route/IP nonce 关联、计划逻辑请求数、已启动逻辑请求数、HTTP 尝试数、观测数、失败数和停止原因。普通 workflow trace 只记录这些计数，不输出完整 route host、IP 或 nonce。

只读探测报告升至 schema v2，观测包含 `route_hosts`；响应文件仍以稳定 observation ID 命名。DoH profile ID/version 保持 `qq-pcconfig-doh` v1；探测 budget version 升至 2。状态文件 schema v1、发布参数、workflow 单次 CLI 调用和发布策略不变。

## 对 RFC 0001 的替代范围

本 RFC 明确替代 RFC 0001 中以下条款，不改写其历史文本：

- “每条 `(route_host, IP)` 串行执行九个逻辑变体”改为每 IP 执行序号 1–8、每关联执行序号 9。
- HTTP 预算中的 32 条连接路由、288 个逻辑请求和 864 次尝试改为 272 个 route/IP 关联、400 个逻辑请求和 1,200 次尝试；16 个唯一 IP 上限保留。
- 完整性中“每条唯一连接路由的 9 项均有效”改为本 RFC 的 IP 共享矩阵与逐关联 nonce 覆盖条件。
- 报告 schema v1 改为 schema v2，新增 `route_hosts` 观测集合。

RFC 0001 的 DoH profile、官方 endpoint 身份、DNS 预算、响应校验、失败关闭、冲突检查、发布门禁和状态 schema 继续适用。

## 验收

- 同 IP 多 route host 只请求一组序号 1–8，并为每个关联请求不同序号 9 nonce。
- 不同 IP 各自获得完整序号 1–8 矩阵；多 provider 来源仍全部留在 DNS 证据中。
- core 对遗漏/伪造 route host 集合、矩阵缺项、nonce 缺项或重复、重复 ID、冲突和阻塞失败拒绝完整批次。
- 16 IP/272 关联边界计划 400 个逻辑请求；56 关联/最多 16 IP 计划不超过 184 个；超限计划不启动 HTTP。
- source、core、CLI、README 与 RFC 对预算版本、报告 schema 和工作语义一致；工作区验证套件通过。
