<div align="center">

# AI Builder Controller

**English** · [简体中文](README.zh-CN.md)

**One control plane. Every coding agent. Every machine.**

[![CI](https://img.shields.io/github/actions/workflow/status/yttydcs/ai-builder-controller/ci.yml?branch=main&label=CI&logo=githubactions)](https://github.com/yttydcs/ai-builder-controller/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/yttydcs/ai-builder-controller?sort=date&logo=github)](https://github.com/yttydcs/ai-builder-controller/releases/latest) [![Go 1.25](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)](go.mod) [![GHCR](https://img.shields.io/badge/GHCR-controller-2496ED?logo=docker&logoColor=white)](https://github.com/yttydcs/ai-builder-controller/releases/tag/v0.0.0) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

[**Controller**](https://github.com/yttydcs/ai-builder-controller) · [**Node**](https://github.com/yttydcs/ai-builder-node) · [**Dashboard**](https://github.com/yttydcs/ai-builder-dashboard)

</div>

**A self-hosted Go control plane for coding agents on your Windows and Linux machines.** Enroll execution nodes, share specific working directories and native conversations with a project, and keep session controls, data tables, unified storage, and encrypted Skills/MCP sync behind one API. No agent binary runs on the controller; by default provider logins stay on your execution machines, and optional multi-machine Account Pool sync stores credentials envelope-encrypted (AES-256-GCM) and delivers them only to authorized trusted Nodes.

**中文简介** · 面向多台 Windows／Linux 设备的自托管编程 Agent 控制面。支持原生会话、项目权限、实时数据表、统一存储与加密 Skills／MCP 同步。

| Component | Responsibility |
| --- | --- |
| **Controller** | Account and project authorization, command queues, transcripts, data tables, storage VFS, and encrypted resource sync |
| [**Node**](https://github.com/yttydcs/ai-builder-node) | Runs native Harnesses locally over documented protocols, polls for commands, and delivers results durably |
| [**Dashboard**](https://github.com/yttydcs/ai-builder-dashboard) | Browser workspace for dockable multi-machine sessions, devices, data tables, storage, and collaboration |

## Why AI Builder?

**Coding agents got good. Running them didn't.**

If you use more than one agent or more than one machine, you probably know this:

- **Fragmented.** Codex history lives on the laptop, Claude Code on a Linux box, Antigravity on the workstation. Each has its own Skills, MCP config, and model settings.
- **Trapped on one screen.** A long-running task is only reachable from the terminal that started it. Step away and you're blind.
- **Glued with SSH + tmux.** It works until a session dies, a process orphans, or a teammate needs to see what's happening.
- **Brittle wrappers.** Tools that scrape terminal output or poke at private app databases break on every update.

**AI Builder fixes the operations layer, not the model:**

| You need | AI Builder gives you |
| --- | --- |
| All agents in one place | 7+ built-in Harness profiles (Codex, Antigravity CLI, Claude via ACP, OpenCode, Copilot CLI, Qwen Code, Pi) behind one session API |
| All machines in one place | Enroll Windows, Linux, or Kubernetes workers as Nodes; start sessions on any of them from the browser or `aib` CLI |
| Robust integration | Only **documented native protocols**: ACP v1, Codex App Server, Pi RPC. No TUI scraping, no desktop injection |
| Sessions that survive reality | Durable outbox, explicit failure states, OS process-tree cleanup, restartable drafts |
| One config, everywhere | Skills & MCP synced per device/Harness with versioning, preview, backup, and rollback (AES-GCM encrypted at rest) |
| Real collaboration | Projects with owner/editor/viewer roles, shared histories, live presence, dockable multi-pane workspace, mobile rail |
| Your infra, your keys | Self-hosted. Local provider logins stay on your machines; optional multi-machine Account Pool credentials are envelope-encrypted on the Controller and delivered only to authorized trusted Nodes |

### How it compares

- **vs. SSH + tmux:** same "agents on remote boxes" model, plus a shared UI, persistent history, live presence, mobile access, and process-tree lifecycle safety.
- **vs. a single vendor's agent UI:** vendor-neutral. Mix Codex, Claude, Antigravity, and open-source agents on the same machines, in the same workspace.
- **vs. TUI/desktop wrappers:** built strictly on public protocols, so upstream agent upgrades don't silently break it.

### What it is *not*

- Not a model provider and not a new agent. It runs the coding agents you already use.
- Not magic auto-pilot. You stay in the loop and approvals stay visible.
- Early (`v0.x`). Expect sharp edges — issues and PRs are very welcome.

## Architecture

```mermaid
flowchart LR
    UI["Dashboard"]
    C["Controller API"]
    State["Versioned session and account state"]
    N["Windows or Linux Nodes"]
    H["Native coding agents"]
    PG["PostgreSQL 16<br/>Rows, relations, and outbox"]
    ES["Elasticsearch 7.17<br/>Search index"]
    VFS["Storage VFS<br/>Local, node relay, WebDAV, and mirrors"]
    UI <-->|"Same-origin HTTP and WebSocket"| C
    C <--> State
    N -->|"Outbound polling, ACKs, and event batches"| C
    N <-->|"Public stdio protocols"| H
    C --> PG
    PG -->|"Outbox indexer"| ES
    C -->|"Search"| ES
    C --> VFS
```

## 60-second quick start

Start the core service and check `/healthz`. The first image pull or build may take longer. PostgreSQL and Elasticsearch are optional for this session-only setup.

### Docker

Run in a POSIX shell with Git, Docker, and OpenSSL. The token is generated once and kept in a private file so it can be reused after a restart.

```sh
git clone --depth 1 --branch v0.0.0 https://github.com/yttydcs/ai-builder-controller.git
cd ai-builder-controller
docker build -t ai-builder-controller:local .
```

If your account has package access, you can instead `docker pull ghcr.io/yttydcs/ai-builder-controller/controller:v0.0.0` and set `controller_image` below to that reference.

```sh
umask 077
install -d -m 700 "$HOME/.config/ai-builder"
token_file="$HOME/.config/ai-builder/owner-token"
test -s "$token_file" || openssl rand -hex 32 > "$token_file"
export AI_BUILDER_ADMIN_TOKEN="$(cat "$token_file")"

controller_image=ai-builder-controller:local
docker network inspect ai-builder-demo >/dev/null 2>&1 || docker network create ai-builder-demo
docker volume create ai-builder-controller-data
docker run --rm -v ai-builder-controller-data:/data alpine:3.22 \
  sh -c 'chown 65532:65532 /data && chmod 0700 /data'

# Supply a DSN for PostgreSQL reachable from the container.
: "\${AI_BUILDER_POSTGRES_DSN:?configure PostgreSQL before starting Controller}"

docker run -d --name ai-builder-controller --network ai-builder-demo \
  -p 127.0.0.1:24000:24000 \
  -v ai-builder-controller-data:/data \
  -e AI_BUILDER_ADMIN_TOKEN -e AI_BUILDER_POSTGRES_DSN \
  -e AI_BUILDER_PUBLIC_ORIGIN=http://127.0.0.1:24002 \
  -e AI_BUILDER_ALLOWED_ORIGINS=http://127.0.0.1:24002 \
  "$controller_image"

curl --fail http://127.0.0.1:24000/healthz
```

### From source

With Go 1.25+, Git, and OpenSSL, enter a clone of this repository and run the following in a POSIX shell. Use this launch option on the same port after stopping any Controller container.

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

In a second terminal, run `curl --fail http://127.0.0.1:24000/healthz`. Start the Dashboard and open `http://127.0.0.1:24002` to create the first account using the owner token from the private file. Then create a one-time device enrollment token and bring a Node online. [Dashboard quick start](https://github.com/yttydcs/ai-builder-dashboard#60-second-quick-start) · [Node quick start](https://github.com/yttydcs/ai-builder-node#60-second-quick-start)

## Key engineering highlights

- **Native conversations across machines.** The Node speaks three public protocol families across seven built-in Harness profiles. The Controller scopes each session to a machine and directory, sequences commands and events, and preserves history independently of the active native process.
- **30,000,200 rows and 37,562,291 cross-table relation edges** in a measured benchmark run with PostgreSQL 16 `synchronous_commit=on` and Elasticsearch 7.17 `refresh_interval=1s`. PostgreSQL holds rows, relations, and transactional outbox records; Elasticsearch indexes asynchronously. The table engine supports gzip bulk append, idempotent retries, keyset pagination on supported query paths, and in-place WebSocket updates for eligible scalar edits without a follow-up table query. [Benchmark notes](docs/benchmarks/data-tables.md) · [Table query implementation](internal/capabilities/tables/query.go) · [Outbox indexer](internal/capabilities/tables/outbox.go)
- **Unified storage.** The VFS presents local volumes hardened with Go `os.Root`, storage relayed through enrolled nodes, WebDAV support, and HTTP autoindex mirrors. Resource ownership and storage publication are explicit.
- **Versioned Skill and MCP delivery.** Account-private resources use AES-GCM encryption at rest. Supported native targets expose preview, apply, and rollback with cloud version and native-file hash checks. Optional per-resource policies reconcile delivery to selected owned devices or Harnesses.

Controller requires an explicit PostgreSQL DSN. PostgreSQL stores control-plane data, encrypted session archives, and published Node releases. The local storage directory holds files for local volumes. Tables default to enabled when `AI_BUILDER_ELASTICSEARCH_URL` is configured. `AI_BUILDER_CAP_TABLES=true` requires that URL. Set `AI_BUILDER_CAP_MESSAGING`, `AI_BUILDER_CAP_KNOWLEDGE`, or `AI_BUILDER_CAP_STORAGE` to `false` to disable the corresponding capability. Use `AI_BUILDER_ELASTICSEARCH_USER` and `AI_BUILDER_ELASTICSEARCH_PASSWORD` for Elasticsearch authentication.

## Security and operational guarantees

| Area | Contract |
| --- | --- |
| Account bootstrap | Existing owner Bearer proof creates the first account. Later accounts join by invitation. Email is the local login identifier. Legacy owner Bearer access retains its first-account compatibility scope. Personal resources require the signed-in account. |
| Passwords and sessions | PBKDF2-HMAC-SHA256, 600,000 iterations, per-password salt, and 15–128 Unicode-character passwords. Opaque 12-hour session tokens are hashed at rest. HTTPS uses a `__Host-` cookie with `Secure`, `HttpOnly`, `SameSite=Lax`, and `Path=/`. Local loopback HTTP uses a separate HttpOnly cookie. |
| Browser writes | Exact Origin checks and cookie-authenticated writes use `X-CSRF-Token` and stable UUID `Idempotency-Key` headers. Auth bootstrap, login, and registration send JSON with `X-AIBuilder-Request: 1`. Use HTTPS and a trusted reverse proxy outside loopback. Clients can pin the expected signed-in actor using `X-AIBuilder-Expected-Actor` to detect an account change before a write. |
| Project scope | Owners manage memberships and invitations. Editors start and control project sessions. Viewers read shared history. Only a machine owner enrolls or revokes it and grants a directory. Project access grants trusted execution under that machine's OS/Harness account. Use separate OS accounts or containers for filesystem isolation. |
| Native history | Owners can deliberately share a native thread into a project. Other members can access confirmed native IDs for that project, machine, and Harness. Directory grants and native-thread sharing are separate authorization checks. Imported threads share their continuing history. |
| Enrollment and delivery | Enrollment tokens are single-use and expire after 15 minutes by default. A Node token is scoped to its own machine and loses access on revocation. Ordered commands redeliver until ACK. Stable command and event IDs make repeated deliveries safe and conflicting content returns `409`. |
| Credential custody | Single-machine or local logins remain on the Node host. When multi-machine Account Pool sync is enabled, credentials are stored with envelope encryption (random 32-byte Master DEK wrapped via `HKDF-SHA256(AI_BUILDER_ADMIN_TOKEN)`, AES-256-GCM; lossless key rotation via `AI_BUILDER_PREVIOUS_ADMIN_TOKEN`) and delivered only to authorized trusted Nodes. |
| Outbound SSRF protection | Message channels and remote storage drivers (WebDAV, S3, Google Drive) enforce dial-time IP validation blocking private, loopback, link-local/metadata, and CGNAT addresses with redirects disabled. Setting `AI_BUILDER_ALLOW_PRIVATE_STORAGE_ENDPOINTS=true` (off by default) allows private LAN storage (e.g., NAS/MinIO) **only** for site-admin `global` devices while keeping member `personal` devices blocked. |
| Node OTA updates | Hosted Node releases verify SHA-256 checksums and support optional offline Ed25519 signatures. The Controller delivers the `signature` field only to Nodes that honestly report `signedSelfUpdate: true` (i.e., have a valid Ed25519 verification key active). |

<details>
<summary>API compatibility, persistence, and release checks</summary>

- **Session recovery.** Reconnecting with the same Node instance preserves active sessions. A new instance interrupts the old sessions and retires their pending commands. Native resume opens a new platform session where supported. Persisted transcript events page via `after` and `nextSequence`. `lastResultSequence` identifies the latest persisted assistant/tool/error result for read indicators. Clients treat an omitted field as unknown.
- **Project membership changes.** Removing a member withdraws their contributed locations atomically. Active sessions on those locations cause a `409` until deliberately ended. Previously accepted commands may finish. Previously used invitations cannot restore removed membership.
- **Native catalog and rollout.** Inspection is asynchronous, scoped, and bounded. Upgrade Controller before Nodes. Older Nodes keep private text-only flows and receive an update-required response before shared execution or unsupported controls are queued.
- **Table writes.** Compressed and decoded append bodies are each limited to 64 MiB. Replay an append within one hour using the same `Idempotency-Key` and identical decoded JSON bytes. Changed bytes return `409 IDEMPOTENCY_CONFLICT` after access is checked. Keep Elasticsearch request-durable translog settings.
- **Private state.** Back up the PostgreSQL database and the Controller owner secret together. A Controller holds exclusive advisory ownership of its PostgreSQL schema. Back up local volume files separately when using the local storage driver.
- **Native sync.** Auto-sync defaults to off. Hash or version conflicts surface explicitly. A confirmed native file write reports delivery. The client still controls native reload and tool availability. Rollback or explicit replacement pauses the affected automatic deployment until a policy retry.
- **Builds.** CI tests and vets Go on Windows and Linux. Main publishes the `dev` channel and `v*` tags publish `stable` and GitHub release assets. Controller images target `linux/amd64` and `linux/arm64`, with `GOAMD64=v1` on amd64. `GET /healthz` reports the build version, channel, and available commit/time metadata. [Workflow](https://github.com/yttydcs/ai-builder-controller/actions/workflows/ci.yml) · [Releases](https://github.com/yttydcs/ai-builder-controller/releases)

</details>

## Develop

```sh
go test ./...
go vet ./...
```

The Controller suite covers credential scope, path and capacity admission, command and event idempotency, and state recovery. The Node repository covers public-protocol subprocess behavior. [Node runtime](https://github.com/yttydcs/ai-builder-node) · [Dashboard workspace](https://github.com/yttydcs/ai-builder-dashboard)

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

Commercial dual-licensing is available for organizations that require alternative licensing terms — contact [yttydcs@gmail.com](mailto:yttydcs@gmail.com).
