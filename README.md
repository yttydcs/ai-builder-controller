# AI Builder Agent Controller

An account-scoped HTTP control plane for direct conversations with coding Harnesses on multiple enrolled Windows and Linux machines. Accounts own machines and private sessions; projects explicitly share execution environments and conversation histories through owner/editor/viewer membership.

The former automatic development/build/delivery platform is preserved on `archive/auto-build-20261127` (and its working-checkout archive). Its PostgreSQL data and object storage are not read, migrated or deleted by this controller.

## Run

Go 1.25 is the only build dependency; the application uses the Go standard library.

```powershell
$env:AI_BUILDER_ADMIN_TOKEN = '<a private random token of at least 32 characters>'
$env:AI_BUILDER_STATE_FILE = 'D:\private\agent-platform\controller.json'
$env:AI_BUILDER_HTTP_ADDR = '127.0.0.1:24000'
$env:AI_BUILDER_ALLOWED_ORIGINS = 'http://127.0.0.1:24002'
$env:AI_BUILDER_PUBLIC_ORIGIN = 'http://127.0.0.1:24002'
go run ./cmd/controller
```

On Linux use an absolute private state path such as `/var/lib/agent-platform/controller.json`. The directory is created with mode 0700 and state/lock files with 0600 where supported. On Windows use a directory whose ACL grants access only to the service owner. Keep state on a local filesystem supporting file locks and atomic replacement. Only one controller process may own the file; the OS releases ownership after an exit or crash. Do not share one file across machines or mount it from a network filesystem.

| Environment variable | Meaning |
| --- | --- |
| `AI_BUILDER_ADMIN_TOKEN` | Required owner Bearer credential, at least 32 characters. Never put it in URLs. |
| `AI_BUILDER_STATE_FILE` | Required absolute path for the new versioned JSON state; use a different location from legacy data. |
| `AI_BUILDER_HTTP_ADDR` | Listening address; defaults to `127.0.0.1:24000`. |
| `AI_BUILDER_ALLOWED_ORIGINS` | Comma-separated exact `http(s)://host[:port]` browser origins. Empty denies browser cross-origin access. No wildcard. |
| `AI_BUILDER_PUBLIC_ORIGIN` | Exact public Dashboard origin for reverse-proxy deployment and secure account cookies. Normal browser clients use relative `/api/v1`; they do not enter a backend address. |
| `AI_BUILDER_ALLOW_INSECURE_HTTP` | Boolean, default false. Explicitly allows account cookies on non-loopback HTTP for trusted private-network development; production should use HTTPS. |

HTTP is intended for loopback or a private encrypted network. Terminate HTTPS at your trusted reverse proxy before exposing it outside that network. The public health endpoint is `GET /healthz` (also `/api/v1/healthz`). No Harness executable or provider credential runs on the controller.

## Accounts, projects and native history

The complete v2 DTO/route contract is `../../integration/conversation-platform-v2-contract.md` in the surrounding workspace. The first account is created through `/auth/bootstrap` only with proof of the existing owner Bearer credential. Do not publish that credential or invent an initial password. Setup atomically claims legacy-owned resources; the owner chooses their own local email identifier, display name and password in the UI. Subsequent accounts require a valid project invitation. Email is a local login identifier, not a claim of verified external mailbox ownership. There is no simulated SSO, outbound invitation email or password-reset email service.

Passwords use Go 1.25 standard-library PBKDF2-HMAC-SHA256 with 600,000 iterations, an independent random 16-byte salt and a versioned 32-byte hash. Passwords are 15..128 Unicode characters and are never stored/replayed in plaintext. Expensive password work runs outside the state lock, with bounded login attempts and hashing concurrency. Opaque 12-hour account sessions are stored only as hashes. HTTPS cookies use the `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, no Domain and Path `/`; explicit loopback HTTP uses a non-prefixed HttpOnly cookie. Frontend login/bootstrap/register requests send JSON plus `X-AIBuilder-Request: 1`. Cookie-authenticated resource writes additionally send `X-CSRF-Token` returned by login or `/auth/me` and a stable UUID `Idempotency-Key`; Origin is checked exactly. Legacy Bearer requests retain their original scope for CLI compatibility and map only to the claimed first account, not to other accounts' private resources.

Project owners manage invitations/membership, editors start/control project sessions, and viewers read project histories. All may query public catalogs within their granted project location. Only the account owning a machine can enroll/revoke it or contribute its directory to a project. Shared cwd must match an explicitly bound location under the machine's configured roots. Controller injects trusted `scopeCwd` into outbound shared work; Node resolves canonical paths and enforces scope again. Shared locations require real canonical paths rather than symlink/junction aliases; legacy private workflows retain their existing path compatibility. Project authorization is **not an OS filesystem sandbox**: editor access is trusted remote execution and native permission control using that machine's OS/Harness account. Use separate OS accounts/containers when collaborators must not share that trust.

Removing a member withdraws their contributed project locations in the same transaction. Active project sessions using those contributions cause an explicit 409 requiring their intentional termination first; removal never silently kills processes or leaves authority for new project tasks after success. Machine owners can withdraw their own location grant independently of project membership. Other already accepted commands can finish, while removed members immediately lose subsequent project reads/writes after a successful removal. Previously used invitation tokens and cached accept responses cannot recreate removed membership.

Native histories use only documented Harness interfaces. A machine owner can browse histories in its allowed directories and deliberately resume/import a native thread into a project. Other members can list, read or resume only confirmed platform native IDs already shared with that same project/machine/Harness. Merely sharing cwd does not expose private platform conversations, unimported CLI threads or another project's history. Inspection results are filtered before they enter an operation result, with scope-bound opaque pagination handles. An explicit import shares that native thread's continuing history; use a separate native thread for work that must remain private. Provider/OS credentials never enter the Dashboard.

Catalog/history inspection is an asynchronous, bounded operation delivered through existing outbound Node polling. Old Nodes without `capabilities.inspect` receive a clear 422 rather than an unknown command. Operation results expire after 60 seconds, have a 128 KiB maximum, and may be pruned when new inspections are created. Refresh expired lists with a new request/key. These short-lived derived results are distinct from durable session/event history. Restarted/revoked Nodes cannot revive obsolete inspections, and late valid results are acknowledged so outbox replay can finish. Unsupported ACP/Pi/native features remain explicitly unsupported.

Upgrade Controller before Nodes. This rollout uses the existing `capabilities.inspect` marker to identify the v2 controlled-context transport as well: shared project execution and model/skill overrides are rejected with `NODE_UPDATE_REQUIRED` before queueing to an older profile. Private text-only conversations retain the original protocol. Actual model/history/skill support remains independently negotiated in inspection results; the marker does not claim all provider features exist.

## API

### Data tables: append and rollout

Table JSON POST bodies support `Content-Encoding: gzip`; both the compressed and decoded bodies are limited to 64 MiB. An optional `Idempotency-Key` on authenticated and public-share `rows/append` accepts 1–128 visible ASCII characters. Retry with the same key and the same decoded JSON bytes, within one hour. After checking current access, the server replays the original `inserted`, `rowIds` and `revision` from PostgreSQL, or returns `409 IDEMPOTENCY_CONFLICT` for a different body. Expired receipts are pruned opportunistically.

Cookie-authenticated API calls can send `X-AIBuilder-Expected-Actor`. A different signed-in actor returns `409 AUTH_ACTOR_MISMATCH` without running the operation. Read the actual cookie actor from `X-AIBuilder-Actor-Id`; public-capability and bearer requests do not report an incidental cookie's actor. This does not replace Origin, CSRF, or resource ACL checks.

Outbox schema changes are additive and do not recreate `aib_rows_v1`. On a rolling upgrade with older workers sharing PostgreSQL, set `AI_BUILDER_TABLE_OUTBOX_LEGACY_APPEND=1` on new Controllers until **all** old consumers are stopped; then unset it to emit `append_range` receipts. For rollback, set it again and use the new workers to drain all pending `append_range` receipts before starting old consumers. Older workers do not understand range receipts. Keep PostgreSQL `synchronous_commit=on`, Elasticsearch `refresh_interval=1s`, and request-durable translog settings.

### Native configuration synchronization

Each account-owned Skill or MCP configuration can store an independent automatic
synchronization policy at `GET/POST /api/v1/configurations/{id}/sync-policy`.
Policies use CAS `expectedVersion`, an `autoSync` boolean, and one scope:
`all` owned devices, selected `machineIds`, or selected
`harnesses: [{machineId,harnessId}]`. Default is automatic synchronization off.
One-time preview/apply/rollback remains available without enabling the policy.
No project-specific installation or runtime isolation is implied: profiles can
share the same native configuration and terminal-started clients can read it.

The Controller uses durable targets → preview → apply operations independently
of browser polling. It retries convergence for a new resource/policy revision or
Node instance, while a failed/conflicting revision remains explicit until a
manual apply or policy retry. Automatic writes require an absent/equivalent
managed item or the last confirmed native-file hash. Known platform MCP merges
advance that hash chain; unrelated native edits remain conflicts. Manual rollback
or an explicit replacement of the same native name by another cloud resource
pauses the affected automatic deployment until a policy CAS retry. Resource
updates and Node restarts cannot silently bypass that pause.
Disabling a policy retires undelivered operations; an already received native
write may have completed and cannot be recalled.
An unchanged policy can still be disabled after its device is revoked or its
Agent disappears; adding targets or re-enabling still requires current rights.

Responses distinguish `synced` (confirmed file write/equivalent preview) from
native reload or model-tool availability. Warnings and the native path remain
visible. Same-device profiles advertising the same target share a deployment.
Per-policy Agent targets are bounded at 256; excess scope and queue capacity are
reported without rejecting Node liveness or valid ACKs. Superseded automatic
snapshots are compacted while their command-result hashes retain ACK replay.
The last successful apply receipt remains available through a later pending or
failed revision until another apply succeeds or its seven-day receipt expires.

Memory integration configurations carry an optional account-unique
`integrationKey` (`ai-builder-memory-skill` or `ai-builder-memory-mcp`). Older
configuration clients may omit it; updates preserve the existing identity.
MCP device targets accept the separate validated HTTP definition described in
the Node `RESOURCE_SYNC.md`; generic settings allowlists remain unchanged.

Upgrade Controller before Node and preserve matching state/resources/binaries.
The main state remains version 3 with optional typed policy fields; old strict
binaries do not accept populated new fields. There is no automatic downgrade.

The integration source is `../../integration/agent-platform-contract.md` from the surrounding project. Routes use `/api/v1`. JSON error responses are `{ "error": { "code": "...", "message": "..." } }`.

- Authenticated account: list owned/project-visible machines, enroll/revoke owned machines, create/list/read authorized sessions and projects, and use controls allowed by project role. Legacy owner Bearer retains the first account's scope.
- Enrolling machine: exchange `Authorization: Bearer <enrollmentToken>` at `POST /machines/enroll` for its own `machineId` and `nodeToken`. Enrollment is one-use, expires after 15 minutes by default, and has a maximum lifetime of 24 hours.
- Enrolled machine: heartbeat, poll its own command queue, acknowledge its own commands, and append events only to its own sessions. Credentials are rejected after revocation. The owner token does not impersonate a node token.
- Every owner POST requires `Idempotency-Key` as a stable UUID (32 hex characters or the usual hyphenated form). Retry the same URL and body with the same key. Reusing it for another body returns 409. Successful responses survive restarts.
- Commands are ordered and redelivered until acknowledged. Nodes must persist command IDs and use an outbox; this is not an exactly-once network transport. Repeating an identical result is safe; conflicting results return 409.
- `GET /sessions/{id}/events?after=0` returns at most 100 events by default. Optional `limit` is 1..500. `nextSequence` is a per-session cursor. Event IDs are idempotency keys; conflicting content returns 409. A whole event batch commits atomically once, not once per token.

Machines are online for 30 seconds after a heartbeat. Creating a session requires an online, unrevoked machine, an available Harness, a working directory under its reported roots and unused session capacity. The controller checks paths using the target machine's OS syntax; the Node must still resolve symlinks using its local filesystem. Windows drive-rooted paths are supported; UNC/device paths are explicitly rejected in v1.

Only idle sessions accept a new prompt. Unsupported negotiated capabilities return 422. Permission responses must match a pending advertised option. Failed commands record an error; only failed open marks a session terminal. Other failures preserve the last known native process state, so failure is not mistaken for termination.

`GET /api/v1/sessions` and `GET /api/v1/sessions/{id}` include a read-only `lastResultSequence` number: the latest persisted `assistant_delta`, `assistant_message`, `tool_result` or `error` event sequence, or zero before any such event. It does not advance for user messages, status changes or ordinary notices. This helps a client detect unseen results without opening every transcript; clients talking to an older Controller must treat a missing field as unknown. The projection preserves normal account/project authorization and does not change Node command/Session payloads or the state schema. Its bounded in-memory cache is rebuilt from persisted events after restart.

A changed Node `instanceId` interrupts its old active sessions and retires their pending commands. Old outbox events remain readable history but cannot revive an interrupted/closed session. Network reconnection with the same instance does not interrupt sessions. Resume creates a new platform session using a native history ID, and requires the Harness's advertised resume support; it does not move an active process to another machine.

## Persistence limits and recovery

State contains versioned machines, sessions, command/result history, events, credential hashes and idempotency records. Idempotency response bodies are encrypted using a key derived from the configured owner token; enrollment and node credentials are never stored in plaintext. Preserve that token for replaying existing owner requests. Rotating it immediately invalidates the old owner credential and makes its saved encrypted responses unavailable; issue new requests with new IDs after a deliberate rotation.

Corrupt, incomplete or foreign-schema state fails startup and remains untouched. Valid version-1 or version-2 state receives a byte-identical private `<state>.v<source-version>-<content-digest>.bak` before atomic migration to version 3. Version 1 also receives reserved legacy ownership for first-account claim. Machine/native session IDs, account/password records, Node token hashes, instance IDs, command/event history and original encrypted replay bytes are retained. Foreign account/project fields masquerading as version 1 are rejected. Preserve the original owner token; it remains the encryption secret. Older binaries must not read version 3. After new writes, prefer fixing forward or retaining the new Controller while reverting only UI. Restoring an older binary requires stopping the service, preserving current data, reviewing intervening writes and restoring its matching complete backup.

## Personal assets, configurations and native sync

Personal accounts can upload/download/rename/delete assets, and create/edit/export Skill Markdown, JSON or general text configurations. These resources are stored on the configured Controller, so a remotely deployed Controller supplies account sync across browsers/devices. This does not claim an external cloud provider or verified-email service. Resources and model-pin preferences are private to the signed-in account; legacy Bearer recovery access cannot enumerate or mutate them.

`AI_BUILDER_RESOURCE_DIR` selects a dedicated absolute private directory (default `<AI_BUILDER_STATE_FILE>.resources`). The independent versioned manifest contains ownership/metadata and bounded retry receipts; resource bodies are AES-GCM encrypted with a domain-separated key derived from the existing owner secret. Back up this entire directory, the main state and owner secret together while stopped. Never restore only a manifest while dropping its referenced blobs. Missing/corrupt referenced content fails explicitly; startup recovers only this module's uncommitted blob/temp names. POSIX directories/files use 0700/0600; Windows installations must retain service-owner-only parent ACLs.

Defaults: assets 16MiB each (`AI_BUILDER_MAX_ASSET_BYTES`, maximum64MiB), configuration text 256KiB (`AI_BUILDER_MAX_CONFIGURATION_BYTES`, maximum1MiB), combined account content 256MiB (`AI_BUILDER_MAX_ACCOUNT_RESOURCE_BYTES`), at most1000 items per class. Uploads are bounded JSON/Base64. MIME comes from bytes; only detected PNG/JPEG/GIF/WebP may preview inline. SVG/HTML and general files download as attachments with nosniff/CSP. Names are safe basenames, not filesystem paths. Mutations use account cookie/Origin/CSRF and stable idempotency UUIDs; edits/deletes use expectedVersion and return RESOURCE_CHANGED on conflicts. Files may carry an owned-session reference, but the platform does not scan remote machine files or restore automatic build workflows.

Explicit device sync discovers documented, Node-advertised target IDs. Preview/apply/rollback operations require the machine owner, immutable configuration revision, same Node instance and guarded target hashes. Commands persist only references; encrypted snapshots are decrypted only for delivery to the authenticated Node. Preview results are redacted; credentials/auth files/private databases are not sync targets. New Nodes advertise resourceSync; older Nodes retain ordinary session controls and return an update-required response for new sync controls. Configurations larger than64KiB remain cloud-stored but cannot be synced through this transport. Native files are written only after user preview/apply; a saved cloud configuration never auto-installs or overwrites CLI login state.

Model pins are versioned account preferences keyed by Node-confirmed protocol/native Harness identity, independent of machine/profile names. Disappearing models remain pinned as metadata but do not become fabricated choices. Native catalog refreshes use real forceRefresh/model context, a bounded210-second cold operation, and an explicit owner-scoped cancellation command. Native thinking/mode choices are bounded opaque IDs/values, confirmed by the Node's real per-model public catalog; old Nodes never receive unsupported fields. No global provider defaults are rewritten by the Controller.

A transaction writes a private temporary file, syncs it, then replaces the state file; Linux also syncs the containing directory. The store never silently falls back to empty state. Unchanged liveness heartbeats update memory without rewriting all history; substantive changes/events persist the latest observation.

This initial store is deliberately bounded: 60 MiB for ordinary history, 64 MiB hard ceiling with reserved space for control operations; 10,000 sessions, 1,024 machines and 100,000 ordinary commands plus 1,000 reserved control commands. A session accepts up to 100,000 incoming history events. JSON bodies are at most 1 MiB, batches at most 128 events, and text at most 100,000 Unicode characters. Control-only event batches must be small to use reserved storage. Limits return explicit errors and never discard existing history. Full snapshots are rewritten for each substantive batch; this is intended for personal deployments, not unlimited high-volume telemetry.

Before reaching the limit, stop the controller, preserve a private backup of the state and token, and configure a fresh state file for a new history epoch. Re-enroll Nodes explicitly for that epoch. There is no live pruning or legacy migration command. Do not edit or delete an active controller's state file. Nodes retain their own native history/outboxes, and provider sessions continue through controller outages.

## Verification

```text
go test ./...
go vet ./...
GOOS=windows GOARCH=amd64 go build ./cmd/controller
GOOS=linux GOARCH=amd64 go build ./cmd/controller
```

CI runs tests and vet on Windows and Linux and cross-compiles the application. Tests cover token scope, enrollment reuse/expiry, path and capacity admission, command/event idempotency, permission options, same-session concurrency, atomic failure, restart recovery and corrupt-state refusal. Provider protocol/process tests live in the Node repository; controller tests do not call paid models.
