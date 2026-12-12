<div align="center">

# AI Builder Controller

[English](README.md) · **简体中文**

**一个控制面，统一调度你所有机器上的所有编码 Agent。**

[![CI](https://img.shields.io/github/actions/workflow/status/yttydcs/ai-builder-controller/ci.yml?branch=main&label=CI&logo=githubactions)](https://github.com/yttydcs/ai-builder-controller/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/yttydcs/ai-builder-controller?sort=date&logo=github)](https://github.com/yttydcs/ai-builder-controller/releases/latest) [![Go 1.25](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)](go.mod) [![GHCR](https://img.shields.io/badge/GHCR-controller-2496ED?logo=docker&logoColor=white)](https://github.com/yttydcs/ai-builder-controller/releases/tag/v0.0.0) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

[**Controller**](https://github.com/yttydcs/ai-builder-controller/blob/main/README.zh-CN.md) · [**Node**](https://github.com/yttydcs/ai-builder-node/blob/main/README.zh-CN.md) · [**Dashboard**](https://github.com/yttydcs/ai-builder-dashboard/blob/main/README.zh-CN.md)

</div>

**面向多台 Windows / Linux 机器的自托管 Go 编程 Agent 控制面。** 将你的开发机、服务器与容器节点注册进来，按项目粒度共享指定工作目录与原生会话，把会话控制、千万级数据表、统一存储与加密 Skills/MCP 同步收口到同一套 API 之下。控制面自身**绝不运行任何 Agent 可执行程序**；单机或未启用号池同步时模型登录态仅留在你的执行机器上；启用多机号池同步时，控制面以信封加密（AES-256-GCM）托管凭据并仅向已授权的受信 Node 下发。

| 模块 | 核心职责 |
| --- | --- |
| **Controller** | 账号与项目 RBAC 鉴权、命令队列、持久化会话记录、数据表引擎、统一存储 VFS、加密配置同步 |
| [**Node**](https://github.com/yttydcs/ai-builder-node/blob/main/README.zh-CN.md) | 在目标机器上通过公开原生协议启动各类编码 Agent、轮询拉取命令并可靠投递结果 |
| [**Dashboard**](https://github.com/yttydcs/ai-builder-dashboard/blob/main/README.zh-CN.md) | 浏览器协作工作台，支持多机拖拽分屏会话、设备管理、数据表、存储浏览与移动端访问 |

## 为什么做 AI Builder？

**编程 Agent 已经很强，但跨机器管理它们依然非常原始。**

如果你同时用不止一个 Agent 或不止一台电脑，一定遇到过这些问题：

- **高度割裂**：笔记本上跑 Codex，Linux 服务器上跑 Claude Code，工作站上跑 Antigravity——历史记录、Skills、MCP 配置和模型设置各自为政。
- **被锁死在单块屏幕上**：挂起的长任务只能守在启动它的那个终端里看，一离开电脑就彻底失联。
- **靠 SSH + tmux 硬凑**：一旦断连、进程变成孤儿、或队友想看进度，整套流程立刻散架。
- **脆弱的非官方壳子**：靠抓取终端文本或偷读桌面端私有数据库的工具，上游一升级就崩。

**AI Builder 解决的是“运行与协作层”，而不是再造一个模型：**

| 你的真实需求 | AI Builder 提供的能力 |
| --- | --- |
| 把所有 Agent 管到一处 | 内置 7+ 主流 Harness 配置（Codex、Antigravity CLI、Claude ACP、OpenCode、Copilot CLI、Qwen Code、Pi）统一会话 API |
| 把所有机器管到一处 | 将 Windows、Linux 或 Kubernetes Worker 注册为 Node，在浏览器或 `aib` CLI 中随时发起会话 |
| 稳定不被上游更新打断 | **只走官方公开协议**：ACP v1、Codex App Server、Pi RPC，绝不抓屏、不注入桌面应用 |
| 长任务抗断网、不留孤儿进程 | 持久化 Outbox 保障至少一次投递，显式失败状态、操作系统级进程树清理、草稿可恢复 |
| 配置一处维护、多机同步 | Skills 与 MCP 按设备/Harness 分发，支持版本校验、预览、备份、回滚与静态 AES-GCM 加密 |
| 真正的多人协作工作台 | 项目级 `owner`/`editor`/`viewer` 角色、共享会话历史、实时在线态、拖拽分屏画布与移动端视图 |
| 密钥掌握在自己手里 | 完全自托管；单机登录态留在执行机器上，启用多机号池同步时经信封加密托管于自有控制面，仅向已授权的受信 Node 下发 |

### 横向对比

- **对比 SSH + tmux**：同样在远端机器跑原生 Agent，但多了统一 UI、持久化历史、实时在线态、移动端继续对话以及进程树安全退出。
- **对比单厂商官方客户端**：厂商中立——你可以在同一台机器、同一个工作台里把 Codex、Claude、Antigravity 和开源 Agent 并排调度。
- **对比 TUI 抓屏/桌面注入工具**：严格基于公开协议栈构建，上游升级不会静默破坏。

### 它**不是**什么

- 不是模型提供商，也不是新造的 Agent——它编排的是你已经在用的编码 Agent。
- 不是黑盒全自动托管——审批、中断和每一步工具调用始终对你透明可控。
- 仍处于早期（`v0.x`），欢迎提 Issue 和 PR 一起打磨。

## 系统架构

```mermaid
flowchart LR
    UI["Dashboard 工作台"]
    C["Controller API"]
    State["版本化会话与账号状态"]
    N["Windows / Linux Nodes"]
    H["原生编码 Agent"]
    PG["PostgreSQL 16<br/>行数据、关联边与 Outbox"]
    ES["Elasticsearch 7.17<br/>搜索索引"]
    VFS["统一存储 VFS<br/>本地、节点中继、WebDAV 与镜像站"]
    UI <-->|"同源 HTTP + WebSocket"| C
    C <--> State
    N -->|"主动轮询、ACK 与批量事件"| C
    N <-->|"公开 stdio 协议"| H
    C --> PG
    PG -->|"Outbox 异步索引"| ES
    C -->|"检索"| ES
    C --> VFS
```

## 60 秒快速启动

以下示例启动核心控制面并验证 `/healthz`（纯会话模式无需 PostgreSQL / Elasticsearch）。

### Docker 启动

```sh
git clone --depth 1 --branch v0.0.0 https://github.com/yttydcs/ai-builder-controller.git
cd ai-builder-controller
docker build -t ai-builder-controller:local .
```

生成一次性管理员根令牌并启动容器：

```sh
umask 077
install -d -m 700 "$HOME/.config/ai-builder"
token_file="$HOME/.config/ai-builder/owner-token"
test -s "$token_file" || openssl rand -hex 32 > "$token_file"
export AI_BUILDER_ADMIN_TOKEN="$(cat "$token_file")"

docker network inspect ai-builder-demo >/dev/null 2>&1 || docker network create ai-builder-demo
docker volume create ai-builder-controller-data
docker run --rm -v ai-builder-controller-data:/data alpine:3.22 \
  sh -c 'chown 65532:65532 /data && chmod 0700 /data'

# 先配置容器可访问的 PostgreSQL DSN。
: "\${AI_BUILDER_POSTGRES_DSN:?请先配置 PostgreSQL}"

docker run -d --name ai-builder-controller --network ai-builder-demo \
  -p 127.0.0.1:24000:24000 \
  -v ai-builder-controller-data:/data \
  -e AI_BUILDER_ADMIN_TOKEN -e AI_BUILDER_POSTGRES_DSN \
  -e AI_BUILDER_PUBLIC_ORIGIN=http://127.0.0.1:24002 \
  -e AI_BUILDER_ALLOWED_ORIGINS=http://127.0.0.1:24002 \
  ai-builder-controller:local

curl --fail http://127.0.0.1:24000/healthz
```

### 源码启动（Go 1.25+）

```sh
umask 077
install -d -m 700 "$HOME/.config/ai-builder" "$HOME/.local/state/ai-builder"
token_file="$HOME/.config/ai-builder/owner-token"
test -s "$token_file" || openssl rand -hex 32 > "$token_file"
export AI_BUILDER_ADMIN_TOKEN="$(cat "$token_file")"
export AI_BUILDER_POSTGRES_DSN='postgres://controller@127.0.0.1:5432/ai_builder'
export AI_BUILDER_STORAGE_DIR="$HOME/.local/state/ai-builder/storage"
export AI_BUILDER_HTTP_ADDR=127.0.0.1:24000
export AI_BUILDER_PUBLIC_ORIGIN=http://127.0.0.1:24002
export AI_BUILDER_ALLOWED_ORIGINS=http://127.0.0.1:24002
go run ./cmd/controller
```

接着启动 [Dashboard](https://github.com/yttydcs/ai-builder-dashboard/blob/main/README.zh-CN.md#60-秒快速启动) 并在浏览器打开 `http://127.0.0.1:24002` 完成首个管理员账号初始化，然后签发设备注册令牌并接入 [Node](https://github.com/yttydcs/ai-builder-node/blob/main/README.zh-CN.md#60-秒快速启动)。

## 核心工程亮点

- **跨机器原生会话编排**：Node 支持三大公开协议家族与 7+ 内置 Harness；Controller 按机器与目录约束执行边界，对命令和事件严格定序，会话历史独立于底层进程持久保留。
- **30,000,200 行与 37,562,291 条跨表关联边实测验证**：在 PostgreSQL 16（`synchronous_commit=on`）+ Elasticsearch 7.17（`refresh_interval=1s`）强持久化配置下完成压测。支持 gzip 批量幂等追加、Keyset 游标分页以及免二次查询的 WebSocket 原地标量更新。[压测记录](docs/benchmarks/data-tables.md) · [查询实现](internal/capabilities/tables/query.go) · [Outbox 索引器](internal/capabilities/tables/outbox.go)
- **统一存储 VFS**：基于 Go `os.Root` 加固的本地卷、通过已注册 Node 中继的远端存储、WebDAV 与 HTTP 自动索引镜像站，权限与发布边界清晰显式。
- **版本化 Skills 与 MCP 安全同步**：个人云端资源采用 AES-GCM 静态加密，下发至设备原生目标时强制校验云端版本与本地文件哈希，支持预览、备份与一键回滚。

Controller 启动必须提供显式 PostgreSQL DSN。控制面数据、加密会话归档和已发布 Node 制品保存在 PostgreSQL。存储目录用于本地卷用户文件。配置 `AI_BUILDER_ELASTICSEARCH_URL` 时默认启用 Tables，显式设为 `AI_BUILDER_CAP_TABLES=true` 时必须提供该 URL。Messaging、Knowledge 和 Storage 分别可用 `AI_BUILDER_CAP_MESSAGING`、`AI_BUILDER_CAP_KNOWLEDGE`、`AI_BUILDER_CAP_STORAGE` 设为 `false` 关闭。ES 认证通过 `AI_BUILDER_ELASTICSEARCH_USER` 与 `AI_BUILDER_ELASTICSEARCH_PASSWORD` 配置。

## 安全与运行保障

| 领域 | 工程契约 |
| --- | --- |
| 账号初始化 | 首个管理员通过根令牌 Proof 完成 bootstrap，后续成员通过一次性项目邀请加入 |
| 口令与会话 | Go 1.25 标准库 PBKDF2-HMAC-SHA256（600,000 次迭代 + 独立随机盐）；12 小时不透明会话令牌仅存哈希；HTTPS 使用 `__Host-` + `Secure` + `HttpOnly` + `SameSite=Lax` Cookie |
| 浏览器写保护 | 严格校验 `Origin`、`X-CSRF-Token`、稳定 UUID `Idempotency-Key` 与 `X-AIBuilder-Request: 1`，可选 `X-AIBuilder-Expected-Actor` 防切号误写 |
| 项目权限边界 | `owner` 管理成员与邀请，`editor` 发起并控制项目会话，`viewer` 只读共享历史；项目授权不是操作系统沙箱，强隔离请使用独立 OS 账户或容器 |
| 节点注册与投递 | 注册令牌单次有效（默认 15 分钟过期）；Node 令牌仅限本机作用域；有序命令持续重试直至 ACK，重复投递安全幂等，内容冲突返回 `409` |
| 凭据托管边界 | 未启用号池同步时模型登录态仅留在执行节点；启用多机号池同步时采用信封加密（随机 32 字节 Master DEK + `HKDF-SHA256(AI_BUILDER_ADMIN_TOKEN)` + AES-256-GCM，支持 `AI_BUILDER_PREVIOUS_ADMIN_TOKEN` 无损轮换）托管并仅下发至已授权的受信 Node |
| 远端出网 SSRF 防护 | 消息渠道与远端存储驱动（WebDAV、S3、Google Drive）统一执行拨号期 IP 校验，默认拦截私网、环回、链路本地/云元数据与 CGNAT 地址并禁用重定向；设置 `AI_BUILDER_ALLOW_PRIVATE_STORAGE_ENDPOINTS=true`（默认关闭）时**仅**放行站点管理员托管的 `global` 局域网存储（如 NAS/MinIO），普通成员 `personal` 设备始终受拦 |
| Node OTA 分发 | 托管发布包强制校验 SHA-256，支持可选离线 Ed25519 签名；Controller 仅向实际启用有效验签公钥并诚实上报 `signedSelfUpdate: true` 的 Node 下发 `signature` |

## 开发与验证

```sh
go test ./...
go vet ./...
```

CI 在 Windows 与 Linux 上运行全量单测、`go vet` 与真实 PostgreSQL/Elasticsearch 集成测试，并构建 `linux/amd64`（`GOAMD64=v1`）与 `linux/arm64` 双架构镜像；`GET /healthz` 返回实时构建版本、通道、Commit 与构建时间。

## 开源协议

本项目基于 **GNU Affero General Public License v3.0 ([AGPL-3.0](LICENSE))** 开源。

如需在闭源产品或商业托管服务中使用而免除 AGPL-3.0 源码公开义务，可联系 **yttydcs@gmail.com** 获取商业双授权。
